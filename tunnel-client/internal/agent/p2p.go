package agent

import (
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"

	"tunnel-client/internal/protocol"
	"tunnel-client/internal/transport"
)

const (
	p2pHandshakeTimeout     = 5 * time.Second
	p2pStreamOpenTimeout    = 15 * time.Second
	p2pMaxPending           = 32
	p2pMaxHandshakeConns    = 16
	p2pMaxPendingSessionTTL = 2 * time.Minute
)

// P2PConfig configures the agent's direct-connect listener for file transfer.
type P2PConfig struct {
	Enabled         *bool    `yaml:"enabled,omitempty"`
	ListenAddr      string   `yaml:"listen_addr,omitempty"`
	PublicEndpoints []string `yaml:"public_endpoints,omitempty"`
	AutoNATMapping  bool     `yaml:"auto_nat_mapping,omitempty"`
}

// IsEnabled reports whether the P2P listener should be started.
func (c *P2PConfig) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }

func (c *P2PConfig) normalize() error {
	if strings.TrimSpace(c.ListenAddr) == "" {
		c.ListenAddr = "0.0.0.0:0"
	}
	if _, _, err := net.SplitHostPort(c.ListenAddr); err != nil {
		return fmt.Errorf("p2p.listen_addr: %w", err)
	}
	cleaned := make([]string, 0, len(c.PublicEndpoints))
	for _, raw := range c.PublicEndpoints {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		ap, err := netip.ParseAddrPort(raw)
		if err != nil || ap.Port() == 0 {
			return fmt.Errorf("p2p.public_endpoints %q is not a valid ip:port", raw)
		}
		cleaned = append(cleaned, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String())
	}
	c.PublicEndpoints = cleaned
	return nil
}

type p2pPending struct {
	ticket    string
	visitorFP string
	purpose   string
	expiresAt time.Time
	used      bool
}

type p2pState struct {
	listenPort      int
	publicEndpoints []string
	cert            tls.Certificate
	certFP          string
	listener        net.Listener

	mu             sync.Mutex
	pending        map[string]*p2pPending
	mappedEndpoint string
	closed         bool

	sem    chan struct{}
	stopCh chan struct{}
	once   sync.Once
	wg     sync.WaitGroup
}

func (st *p2pState) isClosed() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.closed
}

func (st *p2pState) close() {
	st.once.Do(func() {
		st.mu.Lock()
		st.closed = true
		st.mu.Unlock()
		close(st.stopCh)
		if st.listener != nil {
			_ = st.listener.Close()
		}
	})
	st.wg.Wait()
}

func (a *Agent) startP2P() {
	cfg := a.cfg.P2P
	if !cfg.IsEnabled() {
		a.logger.Info("被控端 P2P 直连已禁用（仅使用服务器中转）")
		return
	}
	cert, fp, err := transport.GenerateP2PCertificate()
	if err != nil {
		a.logger.Warn("被控端 P2P 临时证书生成失败，仅使用服务器中转", "err", err)
		return
	}
	ln, err := net.Listen("tcp4", cfg.ListenAddr)
	if err != nil {
		a.logger.Warn("被控端 P2P 监听失败，仅使用服务器中转", "listen_addr", cfg.ListenAddr, "err", err)
		return
	}
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		a.logger.Warn("被控端 P2P 监听地址异常，仅使用服务器中转", "addr", ln.Addr().String())
		return
	}
	st := &p2pState{
		listenPort:      addr.Port,
		publicEndpoints: append([]string(nil), cfg.PublicEndpoints...),
		cert:            cert,
		certFP:          fp,
		listener:        ln,
		pending:         make(map[string]*p2pPending),
		sem:             make(chan struct{}, p2pMaxHandshakeConns),
		stopCh:          make(chan struct{}),
	}
	a.p2p = st
	st.wg.Add(1)
	go func() {
		defer st.wg.Done()
		a.p2pAcceptLoop(st)
	}()
	if cfg.AutoNATMapping {
		st.wg.Add(1)
		go func() {
			defer st.wg.Done()
			a.runNATMapping(st)
		}()
	}
	a.logger.Info("被控端 P2P 监听已启动", "listen", ln.Addr().String(),
		"auto_nat_mapping", cfg.AutoNATMapping, "public_endpoints", len(cfg.PublicEndpoints))
}

func (a *Agent) stopP2P() {
	if a.p2p != nil {
		a.p2p.close()
	}
}

// P2PListenAddr returns the active P2P listener address, or "" when disabled.
func (a *Agent) P2PListenAddr() string {
	if a.p2p == nil || a.p2p.listener == nil {
		return ""
	}
	return a.p2p.listener.Addr().String()
}

func (a *Agent) p2pAcceptLoop(st *p2pState) {
	for {
		conn, err := st.listener.Accept()
		if err != nil {
			return
		}
		select {
		case st.sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		go func() {
			defer func() { <-st.sem }()
			a.handleP2PConn(st, conn)
		}()
	}
}

// virtualInterfacePrefixes lists interface-name prefixes that belong to
// container/VM bridges rather than a LAN the visitor could reach. Advertising
// their addresses only leaks private topology and muddies dial diagnostics.
var virtualInterfacePrefixes = []string{
	"docker", "veth", "virbr", "vmnet", "vboxnet", "br-", "cni", "flannel",
	"kube", "podman", "calico", "weave",
}

func isVirtualInterface(name string) bool {
	n := strings.ToLower(name)
	for _, prefix := range virtualInterfacePrefixes {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}

func localIPv4Addrs() []netip.Addr {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[netip.Addr]struct{})
	var out []netip.Addr
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || isVirtualInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, ad := range addrs {
			ipNet, ok := ad.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsUnspecified() {
				continue
			}
			ifaceAddr := netip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], ip4[3]})
			if _, ok := seen[ifaceAddr]; ok {
				continue
			}
			seen[ifaceAddr] = struct{}{}
			out = append(out, ifaceAddr)
		}
	}
	return out
}

// endpoints returns the agent's advertised candidate endpoints: LAN IPv4
// addresses, an optional UPnP-mapped public endpoint, configured public
// endpoints and finally loopback (enables same-host direct connections/tests).
func (st *p2pState) endpoints() []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(ep string) {
		if ep == "" {
			return
		}
		if _, ok := seen[ep]; ok {
			return
		}
		if len(out) >= 16 {
			return
		}
		seen[ep] = struct{}{}
		out = append(out, ep)
	}
	port := uint16(st.listenPort)
	for _, ip := range localIPv4Addrs() {
		add(netip.AddrPortFrom(ip, port).String())
	}
	st.mu.Lock()
	mapped := st.mappedEndpoint
	st.mu.Unlock()
	add(mapped)
	for _, ep := range st.publicEndpoints {
		add(ep)
	}
	add(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port).String())
	return out
}

func (a *Agent) p2pRegisterMessage() (protocol.Message, bool) {
	st := a.p2p
	if st == nil || st.isClosed() {
		return protocol.Message{}, false
	}
	eps := st.endpoints()
	if len(eps) == 0 {
		return protocol.Message{}, false
	}
	return protocol.Message{
		Type:         "P2P_REGISTER",
		P2PVersion:   protocol.P2PProtocolVersion,
		P2PEndpoints: eps,
		P2PCertFP:    st.certFP,
	}, true
}

func (a *Agent) sendP2PRegister(ctrl net.Conn) {
	msg, ok := a.p2pRegisterMessage()
	if !ok || ctrl == nil {
		return
	}
	if err := a.writeControl(ctrl, msg); err != nil {
		a.logger.Debug("send P2P_REGISTER failed", "err", err)
		return
	}
	a.logger.Info("被控端 P2P 候选端点已上报", "endpoints", msg.P2PEndpoints)
}

// reportP2P re-registers endpoints on the current control stream (used when an
// automatic NAT mapping becomes available after login).
func (a *Agent) reportP2P() {
	a.mu.Lock()
	ctrl := a.ctrl
	a.mu.Unlock()
	if ctrl == nil {
		return
	}
	a.sendP2PRegister(ctrl)
}

func (a *Agent) clearP2PPending() {
	if a.p2p == nil {
		return
	}
	a.p2p.mu.Lock()
	a.p2p.pending = make(map[string]*p2pPending)
	a.p2p.mu.Unlock()
}

func (a *Agent) handleP2PPrepare(ctrl net.Conn, msg protocol.Message) {
	reply := func(code uint32, text string) {
		_ = a.writeControl(ctrl, protocol.Message{
			Type: "P2P_PREPARE_ACK", RequestID: msg.RequestID,
			P2PSessionID: msg.P2PSessionID, Code: code, Message: text,
		})
	}
	st := a.p2p
	if st == nil || st.isClosed() {
		reply(protocol.ErrP2PUnavailable, "p2p disabled on agent")
		return
	}
	if msg.P2PPurpose != protocol.P2PPurposeFileTransfer ||
		msg.P2PSessionID == "" || msg.P2PTicket == "" ||
		!transport.ValidCertFingerprint(strings.ToLower(strings.TrimSpace(msg.P2PCertFP))) {
		reply(protocol.ErrP2PHandshake, "invalid P2P_PREPARE")
		return
	}
	now := time.Now()
	exp := now.Add(time.Minute)
	if msg.P2PExpiresAtMs > 0 {
		exp = time.UnixMilli(msg.P2PExpiresAtMs)
		if !exp.After(now) {
			reply(protocol.ErrP2PExpired, "p2p session expired")
			return
		}
		if exp.After(now.Add(p2pMaxPendingSessionTTL)) {
			exp = now.Add(p2pMaxPendingSessionTTL)
		}
	}
	fp := strings.ToLower(strings.TrimSpace(msg.P2PCertFP))
	st.mu.Lock()
	if len(st.pending) >= p2pMaxPending {
		for id, p := range st.pending {
			if p.used || now.After(p.expiresAt) {
				delete(st.pending, id)
			}
		}
	}
	if len(st.pending) >= p2pMaxPending {
		st.mu.Unlock()
		reply(protocol.ErrP2PUnavailable, "too many pending p2p sessions")
		return
	}
	st.pending[msg.P2PSessionID] = &p2pPending{
		ticket: msg.P2PTicket, visitorFP: fp,
		purpose: msg.P2PPurpose, expiresAt: exp,
	}
	st.mu.Unlock()
	reply(0, "")
}

func (st *p2pState) lookupPending(sessionID string) (p2pPending, bool) {
	now := time.Now()
	st.mu.Lock()
	defer st.mu.Unlock()
	for id, p := range st.pending {
		if now.After(p.expiresAt) || p.used {
			delete(st.pending, id)
		}
	}
	p, ok := st.pending[sessionID]
	if !ok || p.used || now.After(p.expiresAt) {
		return p2pPending{}, false
	}
	return *p, true
}

func (st *p2pState) consumePending(sessionID, ticket, bindSession, purpose string) uint32 {
	st.mu.Lock()
	defer st.mu.Unlock()
	p, ok := st.pending[sessionID]
	if !ok {
		return protocol.ErrP2PHandshake
	}
	if p.used {
		return protocol.ErrP2PHandshake
	}
	if time.Now().After(p.expiresAt) {
		delete(st.pending, sessionID)
		return protocol.ErrP2PExpired
	}
	if bindSession != sessionID || purpose != p.purpose {
		return protocol.ErrP2PHandshake
	}
	if subtle.ConstantTimeCompare([]byte(ticket), []byte(p.ticket)) != 1 {
		return protocol.ErrP2PHandshake
	}
	p.used = true
	return 0
}

func (a *Agent) handleP2PConn(st *p2pState, raw net.Conn) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(p2pHandshakeTimeout))

	var matchedID string
	base := &tls.Config{
		Certificates: []tls.Certificate{st.cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{protocol.P2PALPN},
		ClientAuth:   tls.RequireAnyClientCert,
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			sid := strings.ToLower(strings.TrimSpace(chi.ServerName))
			p, ok := st.lookupPending(sid)
			if !ok {
				return nil, errors.New("unknown or expired p2p session")
			}
			matchedID = sid
			return &tls.Config{
				Certificates:          []tls.Certificate{st.cert},
				MinVersion:            tls.VersionTLS13,
				NextProtos:            []string{protocol.P2PALPN},
				ClientAuth:            tls.RequireAnyClientCert,
				InsecureSkipVerify:    true,
				VerifyPeerCertificate: transport.VerifyP2PFingerprint(p.visitorFP),
			}, nil
		},
	}
	tlsConn := tls.Server(raw, base)
	if err := tlsConn.Handshake(); err != nil {
		a.logger.Debug("被控端 P2P TLS 握手失败", "remote", raw.RemoteAddr().String(), "err", err)
		return
	}
	if tlsConn.ConnectionState().NegotiatedProtocol != protocol.P2PALPN || matchedID == "" {
		a.logger.Debug("被控端 P2P ALPN/会话不匹配", "remote", raw.RemoteAddr().String())
		return
	}
	bind, err := protocol.ReadMessage(tlsConn)
	if err != nil {
		a.logger.Debug("被控端读取 P2P_BIND 失败", "err", err)
		return
	}
	if bind.Type != "P2P_BIND" {
		_ = protocol.WriteMessage(tlsConn, protocol.Message{Type: "P2P_BIND_ACK", Code: protocol.ErrP2PHandshake, Message: "expected P2P_BIND"})
		return
	}
	if code := st.consumePending(matchedID, bind.P2PTicket, bind.P2PSessionID, bind.P2PPurpose); code != 0 {
		_ = protocol.WriteMessage(tlsConn, protocol.Message{
			Type: "P2P_BIND_ACK", P2PSessionID: matchedID, Code: code, Message: protocol.ErrorMessage(code),
		})
		a.logger.Warn("被控端拒绝 P2P 绑定", "session_id", matchedID, "code", code)
		return
	}
	if err := protocol.WriteMessage(tlsConn, protocol.Message{
		Type: "P2P_BIND_ACK", P2PSessionID: matchedID, Code: 0,
	}); err != nil {
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	ycfg := yamux.DefaultConfig()
	ycfg.KeepAliveInterval = 15 * time.Second
	ycfg.ConnectionWriteTimeout = 30 * time.Second
	ycfg.LogOutput = io.Discard
	sess, err := yamux.Server(tlsConn, ycfg)
	if err != nil {
		return
	}
	defer sess.Close()

	streamCh := make(chan net.Conn, 1)
	go func() {
		stream, err := sess.AcceptStream()
		if err != nil {
			return
		}
		streamCh <- stream
	}()
	var stream net.Conn
	select {
	case stream = <-streamCh:
	case <-time.After(p2pStreamOpenTimeout):
		return
	case <-sess.CloseChan():
		return
	case <-st.stopCh:
		return
	}
	a.handleP2PStream(stream)
}

func (a *Agent) handleP2PStream(stream net.Conn) {
	defer stream.Close()
	_ = stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	h, err := protocol.ReadHeader(stream)
	if err != nil {
		a.logger.Debug("被控端读取 P2P 业务流头部失败", "err", err)
		return
	}
	_ = stream.SetReadDeadline(time.Time{})
	if cid := a.clientID.Load(); cid != 0 && h.ClientID != cid {
		_ = protocol.WriteAck(stream, protocol.ErrTargetNotAllowed)
		a.logger.Warn("被控端拒绝 P2P 文件流（ClientID 不匹配）", "request_id", h.RequestID)
		return
	}
	if !h.IsP2P() || !h.IsFileTransfer() || h.Protocol != protocol.ProtoFileTransfer || h.IsRouteMode() || h.ServiceID != 0 {
		_ = protocol.WriteAck(stream, protocol.ErrProtoMismatch)
		a.logger.Warn("被控端拒绝 P2P 文件流（头部组合非法）", "request_id", h.RequestID, "proto", h.Protocol, "flags", h.Flags)
		return
	}
	if !a.fileTransfer.IsEnabled() {
		_ = protocol.WriteAck(stream, protocol.ErrFileDisabled)
		a.logger.Warn("被控端拒绝 P2P 文件流（文件接收已禁用）", "request_id", h.RequestID)
		return
	}
	if err := protocol.WriteAck(stream, 0); err != nil {
		a.logger.Warn("被控端 P2P 文件流确认失败", "request_id", h.RequestID, "err", err)
		return
	}
	a.logger.Debug("被控端 P2P 文件流已建立", "request_id", h.RequestID, "remote", stream.RemoteAddr().String())
	a.handleFileTransfer(stream, h)
}
