package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// This file implements optional automatic NAT port mapping for the agent P2P
// listener using UPnP IGD (WANIPConnection / WANPPPConnection, v1 and v2).
// It is pure Go (stdlib only) and best-effort: any failure is non-fatal and
// the agent simply keeps relying on LAN/public-endpoint candidates + relay.

const (
	upnpLeaseSeconds  = 3600
	upnpRenewInterval = 25 * time.Minute
	upnpRetryInterval = 60 * time.Second
	upnpHTTPTimeout   = 3 * time.Second
	upnpDescription   = "TunnelFly P2P"
)

type upnpServiceXML struct {
	ServiceType string `xml:"serviceType"`
	ControlURL  string `xml:"controlURL"`
}

type upnpDeviceNode struct {
	DeviceType  string `xml:"deviceType"`
	ServiceList struct {
		Services []upnpServiceXML `xml:"service"`
	} `xml:"serviceList"`
	DeviceList struct {
		Devices []upnpDeviceNode `xml:"device"`
	} `xml:"deviceList"`
}

type upnpRootXML struct {
	URLBase string         `xml:"URLBase"`
	Device  upnpDeviceNode `xml:"device"`
}

type upnpGateway struct {
	serviceType string
	controlURL  string
	client      *http.Client
}

var (
	reUPnPExternalIP = regexp.MustCompile(`(?s)<NewExternalIPAddress>\s*([^<]*?)\s*</NewExternalIPAddress>`)
	reUPnPErrorCode  = regexp.MustCompile(`(?s)<errorCode>\s*(\d+)\s*</errorCode>`)
	reUPnPErrorDesc  = regexp.MustCompile(`(?s)<errorDescription>\s*([^<]*?)\s*</errorDescription>`)
)

func (st *p2pState) setMappedEndpoint(ep string) {
	st.mu.Lock()
	st.mappedEndpoint = ep
	st.mu.Unlock()
}

// runNATMapping discovers an UPnP IGD gateway, maps the P2P listener port,
// publishes the resulting public endpoint and renews the lease until stop.
func (a *Agent) runNATMapping(st *p2pState) {
	port := st.listenPort
	for {
		select {
		case <-st.stopCh:
			return
		default:
		}
		gw, localIP, extIP, extPort, err := attemptUPnPMapping(port)
		if err != nil {
			a.logger.Info("自动 NAT 端口映射（UPnP IGD）暂不可用，稍后重试", "err", err)
		} else {
			ep := net.JoinHostPort(extIP, strconv.Itoa(extPort))
			st.setMappedEndpoint(ep)
			a.logger.Info("已通过 UPnP IGD 建立自动 NAT 端口映射",
				"external", ep, "local", net.JoinHostPort(localIP, strconv.Itoa(port)))
			a.reportP2P()
			mappingAlive := true
			for mappingAlive {
				select {
				case <-st.stopCh:
					bestEffortDeleteMapping(gw, extPort)
					st.setMappedEndpoint("")
					return
				case <-time.After(upnpRenewInterval):
					if err := gw.addPortMapping(localIP, port, extPort, upnpLeaseSeconds); err != nil {
						a.logger.Warn("UPnP 端口映射续租失败，将重新发现网关", "err", err)
						mappingAlive = false
						break
					}
					if ip, err := gw.externalIP(); err == nil && ip != "" && ip != extIP {
						extIP = ip
						ep = net.JoinHostPort(extIP, strconv.Itoa(extPort))
						st.setMappedEndpoint(ep)
						a.logger.Info("UPnP 映射公网地址已更新", "external", ep)
						a.reportP2P()
					}
				}
			}
			bestEffortDeleteMapping(gw, extPort)
			st.setMappedEndpoint("")
			a.reportP2P()
		}
		select {
		case <-st.stopCh:
			return
		case <-time.After(upnpRetryInterval):
		}
	}
}

func bestEffortDeleteMapping(gw *upnpGateway, extPort int) {
	_ = gw.deletePortMapping(extPort)
}

func attemptUPnPMapping(port int) (*upnpGateway, string, string, int, error) {
	locations, err := ssdpDiscoverIGD(2 * time.Second)
	if err != nil {
		return nil, "", "", 0, err
	}
	if len(locations) == 0 {
		return nil, "", "", 0, errors.New("no UPnP IGD gateway responded")
	}
	var lastErr error
	for _, loc := range locations {
		gw, err := fetchUPnPDescription(loc)
		if err != nil {
			lastErr = err
			continue
		}
		localIP, err := localIPForURL(gw.controlURL)
		if err != nil {
			lastErr = err
			continue
		}
		extIP, err := gw.externalIP()
		if err != nil {
			lastErr = err
			continue
		}
		for _, extPort := range candidateExternalPorts(port) {
			if err := gw.addPortMapping(localIP, port, extPort, upnpLeaseSeconds); err != nil {
				lastErr = err
				continue
			}
			return gw, localIP, extIP, extPort, nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no usable UPnP WAN connection service found")
	}
	return nil, "", "", 0, lastErr
}

func candidateExternalPorts(listenPort int) []int {
	ports := []int{listenPort}
	seen := map[int]struct{}{listenPort: {}}
	for i := 0; i < 4 && len(ports) < 4; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(20000))
		if err != nil {
			break
		}
		p := 40000 + int(n.Int64())
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		ports = append(ports, p)
	}
	return ports
}

func ssdpDiscoverIGD(timeout time.Duration) ([]string, error) {
	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	// Some IGDs only answer specific search targets; query the common variants.
	searchTargets := []string{
		"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
		"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
		"urn:schemas-upnp-org:service:WANIPConnection:1",
		"urn:schemas-upnp-org:service:WANIPConnection:2",
		"upnp:rootdevice",
		"ssdp:all",
	}
	// Send from every non-virtual IPv4 interface: the kernel's default
	// multicast route can pick the wrong NIC on multi-homed hosts (e.g. VPN
	// or container bridges).
	ips := localIPv4Addrs()
	if len(ips) == 0 {
		ips = []netip.Addr{netip.IPv4Unspecified()}
	}
	deadline := time.Now().Add(timeout)
	locations := make(chan string, 32)
	var wg sync.WaitGroup
	sent := 0
	for _, ip := range ips {
		laddr := &net.UDPAddr{IP: net.IPv4zero, Port: 0}
		if !ip.IsUnspecified() {
			laddr.IP = net.IP(ip.AsSlice())
		}
		conn, err := net.ListenUDP("udp4", laddr)
		if err != nil {
			continue
		}
		sent++
		wg.Add(1)
		go func(c *net.UDPConn) {
			defer wg.Done()
			defer c.Close()
			_ = c.SetReadDeadline(deadline)
			for _, st := range searchTargets {
				msg := "M-SEARCH * HTTP/1.1\r\n" +
					"HOST: 239.255.255.250:1900\r\n" +
					"MAN: \"ssdp:discover\"\r\n" +
					"MX: 1\r\n" +
					"ST: " + st + "\r\n\r\n"
				_, _ = c.WriteToUDP([]byte(msg), dst)
			}
			buf := make([]byte, 4096)
			for {
				n, _, err := c.ReadFromUDP(buf)
				if err != nil {
					return
				}
				loc := parseSSDPLocation(string(buf[:n]))
				if loc == "" {
					continue
				}
				select {
				case locations <- loc:
				default:
				}
			}
		}(conn)
	}
	if sent == 0 {
		return nil, errors.New("no usable network interface for SSDP")
	}
	go func() {
		wg.Wait()
		close(locations)
	}()
	seen := make(map[string]struct{})
	var out []string
	timer := time.NewTimer(timeout + 200*time.Millisecond)
	defer timer.Stop()
collect:
	for {
		select {
		case loc, ok := <-locations:
			if !ok {
				break collect
			}
			if _, dup := seen[loc]; dup {
				continue
			}
			seen[loc] = struct{}{}
			out = append(out, loc)
		case <-timer.C:
			break collect
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no SSDP response")
	}
	return out, nil
}

func parseSSDPLocation(resp string) string {
	for _, line := range strings.Split(resp, "\r\n") {
		if line == "" {
			break // end of headers
		}
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(line[:i]), "location") {
			return strings.TrimSpace(line[i+1:])
		}
	}
	return ""
}

func fetchUPnPDescription(location string) (*upnpGateway, error) {
	loc, err := url.Parse(location)
	if err != nil || !loc.IsAbs() || (loc.Scheme != "http" && loc.Scheme != "https") {
		return nil, fmt.Errorf("invalid UPnP location %q", location)
	}
	client := &http.Client{Timeout: upnpHTTPTimeout}
	req, err := http.NewRequest(http.MethodGet, loc.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch UPnP description: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil {
		return nil, err
	}
	return parseUPnPDescription(data, loc)
}

// parseUPnPDescription extracts the WANIPConnection/WANPPPConnection service
// control URL from an IGD device description document.
func parseUPnPDescription(data []byte, location *url.URL) (*upnpGateway, error) {
	var root upnpRootXML
	if err := xml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parse UPnP description: %w", err)
	}
	base := location
	if ub := strings.TrimSpace(root.URLBase); ub != "" {
		if parsed, err := location.Parse(ub); err == nil {
			base = parsed
		}
	}
	var services []upnpServiceXML
	collectWANIPServices(root.Device, &services)
	if len(services) == 0 {
		return nil, errors.New("UPnP gateway has no WANIPConnection/WANPPPConnection service")
	}
	// Prefer WANIPConnection over WANPPPConnection.
	best := services[0]
	for _, svc := range services {
		if strings.Contains(svc.ServiceType, "WANIPConnection") {
			best = svc
			break
		}
	}
	ctl := strings.TrimSpace(best.ControlURL)
	if ctl == "" {
		return nil, errors.New("UPnP service has empty controlURL")
	}
	ref, err := url.Parse(ctl)
	if err != nil {
		return nil, fmt.Errorf("invalid UPnP controlURL: %w", err)
	}
	ctlURL := base.ResolveReference(ref)
	if !ctlURL.IsAbs() {
		return nil, errors.New("UPnP controlURL is not absolute")
	}
	return &upnpGateway{serviceType: strings.TrimSpace(best.ServiceType), controlURL: ctlURL.String(), client: &http.Client{Timeout: upnpHTTPTimeout}}, nil
}

func collectWANIPServices(node upnpDeviceNode, out *[]upnpServiceXML) {
	for _, svc := range node.ServiceList.Services {
		st := strings.TrimSpace(svc.ServiceType)
		if strings.Contains(st, "WANIPConnection") || strings.Contains(st, "WANPPPConnection") {
			*out = append(*out, svc)
		}
	}
	for _, child := range node.DeviceList.Devices {
		collectWANIPServices(child, out)
	}
}

func localIPForURL(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("UPnP control URL has no host")
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	// A connected UDP socket performs route selection without sending packets.
	conn, err := net.DialTimeout("udp4", net.JoinHostPort(host, port), 2*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || ua.IP == nil || ua.IP.IsUnspecified() {
		return "", errors.New("cannot determine local IP for UPnP gateway")
	}
	ip := ua.IP.To4()
	if ip == nil {
		return "", errors.New("local IP for UPnP gateway is not IPv4")
	}
	return ip.String(), nil
}

func (g *upnpGateway) externalIP() (string, error) {
	body, err := g.call("GetExternalIPAddress", nil)
	if err != nil {
		return "", err
	}
	m := reUPnPExternalIP.FindSubmatch(body)
	if len(m) < 2 {
		return "", errors.New("UPnP GetExternalIPAddress response missing address")
	}
	raw := strings.TrimSpace(string(m[1]))
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() {
		return "", fmt.Errorf("UPnP gateway reported invalid external IP %q", raw)
	}
	return addr.Unmap().String(), nil
}

func (g *upnpGateway) isV2() bool {
	return strings.HasSuffix(g.serviceType, ":2")
}

func (g *upnpGateway) addPortMapping(localIP string, internalPort, externalPort, leaseSeconds int) error {
	args := make([][2]string, 0, 8)
	if !g.isV2() {
		args = append(args, [2]string{"NewRemoteHost", ""})
	}
	args = append(args,
		[2]string{"NewExternalPort", strconv.Itoa(externalPort)},
		[2]string{"NewProtocol", "TCP"},
		[2]string{"NewInternalPort", strconv.Itoa(internalPort)},
		[2]string{"NewInternalClient", localIP},
		[2]string{"NewEnabled", "1"},
		[2]string{"NewPortMappingDescription", upnpDescription},
		[2]string{"NewLeaseDuration", strconv.Itoa(leaseSeconds)},
	)
	if err := g.addPortMappingArgs(args); err != nil {
		// Some routers only support permanent leases (error 725).
		if strings.Contains(err.Error(), "error 725") && leaseSeconds != 0 {
			args[len(args)-1][1] = "0"
			return g.addPortMappingArgs(args)
		}
		return err
	}
	return nil
}

func (g *upnpGateway) addPortMappingArgs(args [][2]string) error {
	_, err := g.call("AddPortMapping", args)
	return err
}

func (g *upnpGateway) deletePortMapping(externalPort int) error {
	args := make([][2]string, 0, 3)
	if !g.isV2() {
		args = append(args, [2]string{"NewRemoteHost", ""})
	}
	args = append(args,
		[2]string{"NewExternalPort", strconv.Itoa(externalPort)},
		[2]string{"NewProtocol", "TCP"},
	)
	_, err := g.call("DeletePortMapping", args)
	return err
}

func (g *upnpGateway) call(action string, args [][2]string) ([]byte, error) {
	var body strings.Builder
	body.WriteString(`<?xml version="1.0"?>`)
	body.WriteString(`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>`)
	body.WriteString(`<u:` + action + ` xmlns:u="` + xmlEscape(g.serviceType) + `">`)
	for _, kv := range args {
		body.WriteString("<" + kv[0] + ">" + xmlEscape(kv[1]) + "</" + kv[0] + ">")
	}
	body.WriteString(`</u:` + action + `></s:Body></s:Envelope>`)

	ctx, cancel := context.WithTimeout(context.Background(), upnpHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.controlURL, strings.NewReader(body.String()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+g.serviceType+"#"+action+`"`)
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		code := "unknown"
		desc := strings.TrimSpace(string(data))
		if m := reUPnPErrorCode.FindSubmatch(data); len(m) > 1 {
			code = string(m[1])
		}
		if m := reUPnPErrorDesc.FindSubmatch(data); len(m) > 1 {
			desc = string(m[1])
		}
		if len(desc) > 120 {
			desc = desc[:120]
		}
		return data, fmt.Errorf("UPnP %s failed: HTTP %d error %s (%s)", action, resp.StatusCode, code, desc)
	}
	return data, nil
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
