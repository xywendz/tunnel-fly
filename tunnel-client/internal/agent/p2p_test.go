package agent

import (
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"tunnel-client/internal/protocol"
	"tunnel-client/internal/transport"
)

func TestP2PPendingConsume(t *testing.T) {
	st := &p2pState{pending: map[string]*p2pPending{}}
	st.pending["sess1"] = &p2pPending{
		ticket: "secret-ticket", visitorFP: strings.Repeat("a", 64),
		purpose: protocol.P2PPurposeFileTransfer, expiresAt: time.Now().Add(time.Minute),
	}
	if _, ok := st.lookupPending("missing"); ok {
		t.Fatal("unexpected pending session for unknown id")
	}
	if _, ok := st.lookupPending("sess1"); !ok {
		t.Fatal("pending session not found")
	}
	if code := st.consumePending("sess1", "wrong", "sess1", protocol.P2PPurposeFileTransfer); code != protocol.ErrP2PHandshake {
		t.Fatalf("wrong ticket code = %d, want handshake error", code)
	}
	if code := st.consumePending("sess1", "secret-ticket", "other", protocol.P2PPurposeFileTransfer); code != protocol.ErrP2PHandshake {
		t.Fatalf("session mismatch code = %d, want handshake error", code)
	}
	if code := st.consumePending("sess1", "secret-ticket", "sess1", "other_purpose"); code != protocol.ErrP2PHandshake {
		t.Fatalf("purpose mismatch code = %d, want handshake error", code)
	}
	if code := st.consumePending("sess1", "secret-ticket", "sess1", protocol.P2PPurposeFileTransfer); code != 0 {
		t.Fatalf("valid consume code = %d, want 0", code)
	}
	// One-time use: a replayed ticket must be rejected.
	if code := st.consumePending("sess1", "secret-ticket", "sess1", protocol.P2PPurposeFileTransfer); code == 0 {
		t.Fatal("replayed ticket was accepted")
	}
}

func TestP2PPendingExpiry(t *testing.T) {
	st := &p2pState{pending: map[string]*p2pPending{}}
	st.pending["expired"] = &p2pPending{
		ticket: "t", visitorFP: strings.Repeat("b", 64),
		purpose: protocol.P2PPurposeFileTransfer, expiresAt: time.Now().Add(-time.Second),
	}
	if _, ok := st.lookupPending("expired"); ok {
		t.Fatal("expired pending session should not be returned")
	}
	if code := st.consumePending("expired", "t", "expired", protocol.P2PPurposeFileTransfer); code == 0 {
		t.Fatal("expired pending session should not be consumed")
	}
}

func TestP2PEndpointsIncludeLoopbackAndExcludeInvalid(t *testing.T) {
	st := &p2pState{listenPort: 45678, publicEndpoints: []string{"203.0.113.10:40000"}}
	eps := st.endpoints()
	foundLoopback, foundPublic := false, false
	for _, ep := range eps {
		ap, err := netip.ParseAddrPort(ep)
		if err != nil {
			t.Fatalf("invalid endpoint %q", ep)
		}
		if ap.Port() != 45678 && ap.Port() != 40000 {
			t.Fatalf("unexpected endpoint port in %q", ep)
		}
		if ep == "127.0.0.1:45678" {
			foundLoopback = true
		}
		if ep == "203.0.113.10:40000" {
			foundPublic = true
		}
	}
	if !foundLoopback || !foundPublic {
		t.Fatalf("endpoints missing expected entries: %v", eps)
	}
	st.setMappedEndpoint("198.51.100.7:45678")
	eps = st.endpoints()
	foundMapped := false
	for _, ep := range eps {
		if ep == "198.51.100.7:45678" {
			foundMapped = true
		}
	}
	if !foundMapped {
		t.Fatalf("mapped endpoint missing: %v", eps)
	}
}

func TestP2PConfigNormalize(t *testing.T) {
	var cfg P2PConfig
	if !cfg.IsEnabled() {
		t.Fatal("P2P should be enabled by default")
	}
	if err := cfg.normalize(); err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != "0.0.0.0:0" {
		t.Fatalf("listen_addr = %q", cfg.ListenAddr)
	}
	disabled := false
	cfg.Enabled = &disabled
	if cfg.IsEnabled() {
		t.Fatal("P2P should be disabled when explicitly false")
	}
	bad := P2PConfig{PublicEndpoints: []string{"not-an-endpoint"}}
	if err := bad.normalize(); err == nil {
		t.Fatal("expected invalid public endpoint to fail validation")
	}
}

func TestParseSSDPLocation(t *testing.T) {
	resp := "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.168.1.1:1900/igd.xml\r\nST: upnp:rootdevice\r\n\r\n"
	if got := parseSSDPLocation(resp); got != "http://192.168.1.1:1900/igd.xml" {
		t.Fatalf("location = %q", got)
	}
	if got := parseSSDPLocation("HTTP/1.1 200 OK\r\nX-Test: 1\r\n\r\n"); got != "" {
		t.Fatalf("unexpected location %q", got)
	}
}

func TestParseUPnPDescription(t *testing.T) {
	xmlDoc := `<root>
  <URLBase>http://192.168.1.1:5000</URLBase>
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <serviceList>
      <service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ctl/IPConnPPP</controlURL></service>
    </serviceList>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
        <deviceList>
          <device>
            <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
            <serviceList>
              <service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ctl/IPConnPPP</controlURL></service>
              <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service>
            </serviceList>
          </device>
        </deviceList>
      </device>
    </deviceList>
  </device>
</root>`
	baseURL, err := url.Parse("http://192.168.1.1:1900/igd.xml")
	if err != nil {
		t.Fatal(err)
	}
	gw, err := parseUPnPDescription([]byte(xmlDoc), baseURL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gw.serviceType, "WANIPConnection") {
		t.Fatalf("expected WANIPConnection preference, got %q", gw.serviceType)
	}
	if gw.controlURL != "http://192.168.1.1:5000/ctl/IPConn" {
		t.Fatalf("controlURL = %q", gw.controlURL)
	}
	if _, err := parseUPnPDescription([]byte("<root><device></device></root>"), baseURL); err == nil {
		t.Fatal("expected missing WAN service to fail")
	}
}

func TestParseUPnPDescriptionRelativeControlURL(t *testing.T) {
	xmlDoc := `<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><controlURL>ctl/IPConn</controlURL></service></serviceList></device></root>`
	baseURL, _ := url.Parse("http://192.168.1.1:5000/root/desc.xml")
	gw, err := parseUPnPDescription([]byte(xmlDoc), baseURL)
	if err != nil {
		t.Fatal(err)
	}
	if gw.controlURL != "http://192.168.1.1:5000/root/ctl/IPConn" {
		t.Fatalf("resolved controlURL = %q", gw.controlURL)
	}
	if !gw.isV2() {
		t.Fatal("expected v2 service")
	}
}

func TestP2PUpnpXMLHelpers(t *testing.T) {
	if got := xmlEscape(`a&b<"c">`); !strings.Contains(got, "&amp;") || !strings.Contains(got, "&lt;") {
		t.Fatalf("xmlEscape = %q", got)
	}
	gw := &upnpGateway{serviceType: "urn:schemas-upnp-org:service:WANIPConnection:1", controlURL: "http://127.0.0.1:1/ctl", client: nil}
	if gw.isV2() {
		t.Fatal("v1 service misdetected as v2")
	}
	gwV2 := &upnpGateway{serviceType: "urn:schemas-upnp-org:service:WANIPConnection:2"}
	if !gwV2.isV2() {
		t.Fatal("v2 service not detected")
	}
	ports := candidateExternalPorts(45678)
	if len(ports) != 4 || ports[0] != 45678 {
		t.Fatalf("candidate ports = %v", ports)
	}
}

func TestP2PRegisterMessageShape(t *testing.T) {
	cert, fp, err := transport.GenerateP2PCertificate()
	if err != nil {
		t.Fatal(err)
	}
	st := &p2pState{listenPort: 50000, cert: cert, certFP: fp, publicEndpoints: nil}
	a := &Agent{p2p: st}
	msg, ok := a.p2pRegisterMessage()
	if !ok {
		t.Fatal("expected register message")
	}
	if msg.Type != "P2P_REGISTER" || msg.P2PCertFP != fp || len(msg.P2PEndpoints) == 0 {
		t.Fatalf("unexpected register message: %+v", msg)
	}
}

func TestIsVirtualInterface(t *testing.T) {
	for _, name := range []string{"docker0", "veth12ab", "br-9f3c", "virbr0", "cni0", "vmnet8"} {
		if !isVirtualInterface(name) {
			t.Errorf("expected %q to be filtered", name)
		}
	}
	for _, name := range []string{"eth0", "enp3s0", "wlan0", "br0"} {
		if isVirtualInterface(name) {
			t.Errorf("expected %q to be kept", name)
		}
	}
}
