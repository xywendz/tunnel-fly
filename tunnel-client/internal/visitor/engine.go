package visitor

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"tunnel-client/internal/forward"
	"tunnel-client/internal/protocol"
	"tunnel-client/internal/transport"
)

const visitorVersion = "0.2.0"

// Engine is the access-end host traffic proxy.
type Engine struct {
	cfg    *Config
	logger *slog.Logger
	tlsCfg *tls.Config

	stopCh chan struct{}
	wg     sync.WaitGroup
	mu     sync.Mutex
	sess   *yamux.Session
	ctrl   net.Conn

	clientID   atomic.Uint32
	connected  atomic.Bool // true once VISITOR_HELLO_ACK was received; consumed by run() on disconnect
	active     atomic.Int64
	routesMu   sync.RWMutex
	routes     []protocol.Route
	addrsMu    sync.Mutex
	localAddrs []string

	routeMgr  RouteManager
	tunDev    tun.Device
	tun       *tunStack
	listeners []net.Listener

	rateMu    sync.Mutex
	rateCount int
	rateStart time.Time

	// P2P direct-connect state for file transfer.
	ctrlWriteMu    sync.Mutex
	p2pCert        tls.Certificate
	p2pCertFP      string
	p2pPendingMu   sync.Mutex
	p2pPendingResp map[uint64]chan protocol.Message
	p2pStateMu     sync.Mutex
	p2pFailUntil   time.Time
}

// RouteManager installs and clears the effective split routes on the host.
type RouteManager interface {
	Apply([]protocol.Route) error
	Clear() error
}

// NoopRouteManager skips OS route changes (used for local-listener mode and tests).
type NoopRouteManager struct{}

func (NoopRouteManager) Apply([]protocol.Route) error { return nil }
func (NoopRouteManager) Clear() error                 { return nil }

// New validates the configuration and constructs a visitor Engine.
func New(cfg *Config) (*Engine, error) {
	if cfg == nil {
		return nil, errors.New("visitor config is required")
	}
	c := *cfg
	if err := c.normalize(); err != nil {
		return nil, err
	}
	var caPEM []byte
	if envCA := os.Getenv("TUNNEL_CA_FILE"); envCA != "" {
		b, err := os.ReadFile(envCA)
		if err != nil {
			return nil, fmt.Errorf("read ca_file: %w", err)
		}
		caPEM = b
	}
	tlsCfg, err := transport.ClientTLSConfig(caPEM, false)
	if err != nil {
		return nil, err
	}
	p2pCert, p2pFP, err := transport.GenerateP2PCertificate()
	if err != nil {
		return nil, fmt.Errorf("generate p2p certificate: %w", err)
	}
	e := &Engine{
		cfg:            &c,
		logger:         slog.Default(),
		tlsCfg:         tlsCfg,
		stopCh:         make(chan struct{}),
		routeMgr:       newRouteManager(c.TunName, slog.Default()),
		p2pCert:        p2pCert,
		p2pCertFP:      p2pFP,
		p2pPendingResp: make(map[uint64]chan protocol.Message),
	}
	return e, nil
}

// NewWithOptions constructs an Engine with an injected TUN device and route
// manager for integration tests or custom integrations.
func NewWithOptions(cfg *Config, dev tun.Device, rm RouteManager) (*Engine, error) {
	e, err := New(cfg)
	if err != nil {
		return nil, err
	}
	e.tunDev = dev
	if rm != nil {
		e.routeMgr = rm
	} else {
		e.routeMgr = NoopRouteManager{}
	}
	return e, nil
}

// SetLogger overrides the logger used by the engine.
func (e *Engine) SetLogger(l *slog.Logger) {
	if l != nil {
		e.logger = l
	}
}

// Routes returns the effective routes pushed by the server.
func (e *Engine) Routes() []protocol.Route {
	e.routesMu.RLock()
	defer e.routesMu.RUnlock()
	return append([]protocol.Route(nil), e.routes...)
}

// LocalAddrs returns addresses of active local listeners.
func (e *Engine) LocalAddrs() []string {
	e.addrsMu.Lock()
	defer e.addrsMu.Unlock()
	return append([]string(nil), e.localAddrs...)
}

// Stack returns the gVisor netstack when host-proxy TUN mode is active.
func (e *Engine) Stack() *stack.Stack {
	if e.tun == nil {
		return nil
	}
	return e.tun.stack
}

// StackEndpoint returns the gVisor channel endpoint attached to the TUN device.
func (e *Engine) StackEndpoint() *channel.Endpoint {
	if e.tun == nil {
		return nil
	}
	return e.tun.Endpoint()
}

// writeControl serializes all control-stream writes; PING/PONG keepalive and
// P2P signaling requests may otherwise interleave and corrupt frames.
func (e *Engine) writeControl(ctrl net.Conn, msg protocol.Message) error {
	e.ctrlWriteMu.Lock()
	defer e.ctrlWriteMu.Unlock()
	return protocol.WriteMessage(ctrl, msg)
}

func (e *Engine) stopped() bool {
	select {
	case <-e.stopCh:
		return true
	default:
		return false
	}
}

// Start initializes the TUN/netstack and local listeners, then connects in the background.
func (e *Engine) Start() error {
	if e.tunDev == nil {
		if err := CleanupRoutesFromFile(); err != nil {
			e.logger.Warn("cleanup stale routes failed", "err", err)
		}
	}
	if e.cfg.Mode == "host_proxy" {
		handler := func(src, dst netip.AddrPort) (net.Conn, error) {
			return e.dialTunnel(src, dst, 0)
		}
		var ts *tunStack
		var err error
		if e.tunDev != nil {
			ts, err = newTUNStackWithDevice(e.tunDev, e.cfg, handler, e.logger)
		} else {
			ts, err = newTUNStack(e.cfg, handler, e.logger)
		}
		if err != nil {
			return err
		}
		e.tun = ts
	}
	for _, ll := range e.cfg.LocalListeners {
		ln, err := net.Listen("tcp", ll.Listen)
		if err != nil {
			_ = e.Stop()
			return fmt.Errorf("listen %s: %w", ll.Listen, err)
		}
		e.listeners = append(e.listeners, ln)
		e.addrsMu.Lock()
		e.localAddrs = append(e.localAddrs, ln.Addr().String())
		e.addrsMu.Unlock()
		go e.serveLocalListener(ln, ll.Target)
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.run()
	}()
	return nil
}

// Stop shuts down the engine, its TUN adapter and all split routes.
func (e *Engine) Stop() error {
	select {
	case <-e.stopCh:
		return nil
	default:
		close(e.stopCh)
	}
	e.mu.Lock()
	if e.sess != nil {
		_ = e.sess.Close()
		e.sess = nil
	}
	if e.ctrl != nil {
		_ = e.ctrl.Close()
		e.ctrl = nil
	}
	e.mu.Unlock()
	for _, ln := range e.listeners {
		_ = ln.Close()
	}
	if e.tun != nil {
		e.tun.Close()
		e.tun = nil
	}
	_ = e.routeMgr.Clear()
	e.wg.Wait()
	e.connected.Store(false)
	e.logger.Info("访问端代理已停止")
	return nil
}

// Connected reports whether the visitor currently holds an active tunnel.
func (e *Engine) Connected() bool {
	e.mu.Lock()
	sess := e.sess
	e.mu.Unlock()
	return sess != nil && !sess.IsClosed() && e.clientID.Load() != 0 && !e.stopped()
}

func controlReadDeadline(hb time.Duration) time.Duration {
	deadline := 3 * hb
	if deadline < 3*time.Second {
		deadline = 3 * time.Second
	}
	return deadline
}

// triggerReconnect tears down the current WSS/yamux session when the data
// plane fails (e.g. stale agent session or missing stream ACK). Without this,
// the control channel can still look healthy while every business stream dies,
// leaving the GUI reporting "connected" until the user manually disconnects.
func (e *Engine) triggerReconnect(reason string) {
	e.mu.Lock()
	sess, ctrl := e.sess, e.ctrl
	e.mu.Unlock()
	if sess != nil && !sess.IsClosed() {
		e.logger.Warn("访问端检测到隧道数据通道不可用，立即重连", "reason", reason)
		_ = sess.Close()
		return
	}
	if ctrl != nil {
		_ = ctrl.Close()
	}
}

func (e *Engine) serveLocalListener(ln net.Listener, target string) {
	dst, err := netip.ParseAddrPort(target)
	if err != nil {
		e.logger.Warn("invalid local listener target", "listen", ln.Addr(), "target", target, "err", err)
		return
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			var src netip.AddrPort
			if ap, err := netip.ParseAddrPort(conn.RemoteAddr().String()); err == nil {
				src = ap
			}
			stream, err := e.dialTunnel(src, dst, 0)
			if err != nil {
				e.logger.Warn("local listener dial failed", "target", target, "err", err)
				return
			}
			defer stream.Close()
			forward.Relay(conn, stream, forward.IdleTimeout("raw_tcp", dst.Port()))
		}()
	}
}

func (e *Engine) run() {
	backoff := time.Second
	const maxBackoff = 15 * time.Second
	attempts := 0
	for {
		if e.stopped() {
			return
		}
		err := e.connectOnce()
		if errors.Is(err, errStopped) {
			return
		}
		// Back off only on consecutive connection failures. An established
		// session that dropped resets the delay so the visitor reconnects
		// promptly even after repeated network interruptions.
		if err == nil || e.connected.Swap(false) {
			backoff = time.Second
			attempts = 0
		} else {
			attempts++
			if attempts > 1 {
				e.logger.Info("访问端等待重连", "attempt", attempts, "delay", backoff, "last_err", err)
			}
		}
		select {
		case <-e.stopCh:
			return
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

var errStopped = errors.New("visitor stopped")

func (e *Engine) login() (string, error) {
	body, _ := json.Marshal(map[string]string{
		"host_id":  e.cfg.Auth.HostID,
		"username": e.cfg.Auth.Username,
		"password": e.cfg.Auth.Password,
		"token":    e.cfg.Auth.Token,
	})
	url := transport.HTTPBase(e.cfg.Server.Address) + "/api/v1/visitor/login"
	client := &http.Client{Transport: transport.HTTPClient(e.tlsCfg).Transport, Timeout: 15 * time.Second}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("visitor login request %s: %w", url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", fmt.Errorf("read visitor login response (HTTP %d): %w", resp.StatusCode, err)
	}
	var out struct {
		Code    uint32 `json:"code"`
		Message string `json:"message"`
		Data    struct {
			ClientID    uint32 `json:"client_id"`
			AccessToken string `json:"access_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("decode visitor login response (HTTP %d) failed: %w; body=%q", resp.StatusCode, err, bodySnippet(raw))
	}
	if out.Code != 0 || out.Data.AccessToken == "" {
		return "", fmt.Errorf("visitor login failed (HTTP %d, code=%d): %s", resp.StatusCode, out.Code, out.Message)
	}
	return out.Data.AccessToken, nil
}

// bodySnippet trims and shortens a response body so error logs stay readable
// without flooding the GUI's real-time log tab.
func bodySnippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

func (e *Engine) connectOnce() (retErr error) {
	hostID := e.cfg.Auth.HostID
	server := e.cfg.Server.Address
	e.logger.Info("访问端正在连接服务端", "server", server, "host_id", hostID, "mode", e.cfg.Mode)
	jwt, err := e.login()
	if err != nil {
		e.logger.Warn("访问端登录服务端失败", "server", server, "host_id", hostID, "err", err)
		return err
	}
	e.logger.Info("访问端登录服务端成功，正在建立隧道连接", "server", server, "host_id", hostID)
	url := transport.WSSBase(server) + "/tunnel/visitor"
	sess, _, err := transport.DialWSS(url, "Bearer "+jwt, e.tlsCfg, true)
	if err != nil {
		e.logger.Warn("访问端建立隧道连接失败", "url", url, "host_id", hostID, "err", err)
		return fmt.Errorf("建立隧道连接失败(%s): %w", url, err)
	}
	e.logger.Info("访问端隧道连接已建立，开始握手", "url", url, "host_id", hostID)
	e.mu.Lock()
	e.sess = sess
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		if e.sess == sess {
			e.sess = nil
		}
		if e.ctrl != nil {
			_ = e.ctrl.Close()
			e.ctrl = nil
		}
		e.mu.Unlock()
		_ = sess.Close()
		cid := e.clientID.Load()
		e.clientID.Store(0)
		if !e.stopped() {
			reason := retErr
			if reason == nil {
				reason = errors.New("control session closed")
			}
			e.logger.Warn("访问端已断开连接", "client_id", cid, "host_id", hostID, "server", server, "err", reason)
		}
	}()
	if e.stopped() {
		return errStopped
	}

	ctrl, err := sess.OpenStream()
	if err != nil {
		e.logger.Warn("访问端打开控制流失败", "host_id", hostID, "err", err)
		return fmt.Errorf("打开控制流失败: %w", err)
	}
	e.mu.Lock()
	e.ctrl = ctrl
	e.mu.Unlock()
	defer ctrl.Close()
	if err := e.writeControl(ctrl, protocol.Message{
		Type:          "VISITOR_HELLO",
		TunMTU:        e.cfg.MTU,
		ClientVersion: visitorVersion,
	}); err != nil {
		e.logger.Warn("访问端发送握手请求失败", "host_id", hostID, "err", err)
		return fmt.Errorf("发送 VISITOR_HELLO 失败: %w", err)
	}
	e.logger.Info("访问端已发送握手请求，等待服务端确认被控端", "host_id", hostID, "client_version", visitorVersion, "mtu", e.cfg.MTU)
	hello, err := protocol.ReadMessage(ctrl)
	if err != nil {
		e.logger.Warn("访问端等待握手确认失败", "host_id", hostID, "err", err)
		return fmt.Errorf("read VISITOR_HELLO_ACK: %w", err)
	}
	if hello.Type == "ERROR" {
		e.logger.Warn("访问端握手被服务端拒绝", "host_id", hostID, "code", hello.Code, "message", hello.Message)
		return fmt.Errorf("server rejected visitor: %s", hello.Message)
	}
	if hello.Type != "VISITOR_HELLO_ACK" {
		e.logger.Warn("访问端收到意外的握手消息", "host_id", hostID, "type", hello.Type)
		return fmt.Errorf("unexpected handshake message: %s", hello.Type)
	}
	e.clientID.Store(hello.ClientID)
	e.connected.Store(true)
	e.resetP2PFailure()
	e.setRoutes(hello.Routes)
	if err := e.routeMgr.Apply(hello.Routes); err != nil {
		e.logger.Warn("install split routes failed", "err", err)
	}
	hb := e.cfg.HeartbeatInterval
	if hello.HeartbeatIntervalMs > 0 {
		hb = time.Duration(hello.HeartbeatIntervalMs) * time.Millisecond
	}
	e.logger.Info("访问端已连接被控端", "client_id", hello.ClientID, "host_id", hostID, "server", server, "routes", len(hello.Routes), "heartbeat", hb)
	controlDone := make(chan struct{})
	go func() {
		defer close(controlDone)
		defer func() { _ = sess.Close() }()
		e.controlLoop(ctrl, hb)
	}()
	go func() {
		e.keepAlive(ctrl, hb)
		_ = sess.Close()
	}()
	<-controlDone
	return errors.New("visitor control session closed")
}

func (e *Engine) setRoutes(routes []protocol.Route) {
	e.routesMu.Lock()
	e.routes = append([]protocol.Route(nil), routes...)
	e.routesMu.Unlock()
}

func (e *Engine) controlLoop(ctrl net.Conn, hb time.Duration) {
	deadline := controlReadDeadline(hb)
	_ = ctrl.SetReadDeadline(time.Now().Add(deadline))
	for {
		msg, err := protocol.ReadMessage(ctrl)
		if err != nil {
			if !e.stopped() {
				e.logger.Warn("访问端控制通道断开", "err", err)
			}
			return
		}
		_ = ctrl.SetReadDeadline(time.Now().Add(deadline))
		switch msg.Type {
		case "PONG":
		case "PING":
			_ = e.writeControl(ctrl, protocol.Message{Type: "PONG", TimestampMs: msg.TimestampMs})
		case "VISITOR_HELLO_ACK":
			e.clientID.Store(msg.ClientID)
			e.setRoutes(msg.Routes)
			_ = e.routeMgr.Apply(msg.Routes)
		case "ROUTE_PUSH":
			e.setRoutes(msg.Routes)
			if err := e.routeMgr.Apply(msg.Routes); err != nil {
				e.logger.Warn("apply pushed routes failed", "err", err)
			}
			e.logger.Info("routes updated", "count", len(msg.Routes))
		case "P2P_RESPONSE":
			e.deliverP2PResponse(msg)
		case "ERROR":
			e.logger.Warn("server control error", "code", msg.Code, "message", msg.Message)
			e.failAllP2PPending(msg)
		}
	}
}

func (e *Engine) keepAlive(ctrl net.Conn, hb time.Duration) {
	ticker := time.NewTicker(hb)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			if err := e.writeControl(ctrl, protocol.Message{Type: "PING", TimestampMs: time.Now().UnixMilli()}); err != nil {
				return
			}
		}
	}
}

var (
	errVisitorStreamQuota = errors.New("visitor stream quota exceeded")
	errVisitorStreamRate  = errors.New("visitor new-stream rate limit exceeded")
)

// allowNewStream admits a new yamux stream when both the concurrency cap and
// the new-stream rate limit allow it. The returned error includes the observed
// values so logs can tell quota exhaustion from rate limiting. A rate token is
// consumed only when a stream is actually about to be opened.
func (e *Engine) allowNewStream() error {
	active := int(e.active.Load())
	if active >= e.cfg.MaxStreams {
		return fmt.Errorf("%w (active=%d, limit=%d)", errVisitorStreamQuota, active, e.cfg.MaxStreams)
	}
	now := time.Now()
	e.rateMu.Lock()
	defer e.rateMu.Unlock()
	if now.Sub(e.rateStart) >= time.Second {
		e.rateStart = now
		e.rateCount = 0
	}
	if e.rateCount >= e.cfg.NewStreamsPerSec {
		return fmt.Errorf("%w (limit=%d/s, active=%d, max=%d)", errVisitorStreamRate, e.cfg.NewStreamsPerSec, active, e.cfg.MaxStreams)
	}
	e.rateCount++
	return nil
}

func (e *Engine) matchRoute(dst netip.AddrPort) (uint32, string, string, bool) {
	for _, r := range e.Routes() {
		if !r.Enabled {
			continue
		}
		prefix, err := netip.ParsePrefix(r.CIDR)
		if err != nil || !prefix.Contains(dst.Addr()) {
			continue
		}
		if !protocol.PortAllowed(r.PortPolicy, r.Ports, int(dst.Port())) {
			return 0, "", "", false
		}
		return r.RouteID, r.PortPolicy, r.Ports, true
	}
	return 0, "", "", false
}

// dialTunnel opens a yamux business stream with the 64-byte StreamHeader and
// returns it after the server acknowledges the header.
func (e *Engine) dialTunnel(src, dst netip.AddrPort, _ uint32) (net.Conn, error) {
	fail := func(err error) (net.Conn, error) {
		e.logger.Warn("访问端业务流建立失败", "dst", dst, "err", err)
		return nil, err
	}
	routeID, _, _, ok := e.matchRoute(dst)
	if !ok {
		return fail(fmt.Errorf("destination %s not in effective routes", dst))
	}
	e.mu.Lock()
	sess := e.sess
	e.mu.Unlock()
	if sess == nil || sess.IsClosed() {
		return fail(errors.New("visitor tunnel is disconnected (fail-closed)"))
	}
	if err := e.allowNewStream(); err != nil {
		return fail(err)
	}
	stream, err := sess.OpenStream()
	if err != nil {
		e.triggerReconnect("打开业务流失败: " + err.Error())
		return fail(err)
	}
	h := protocol.StreamHeader{
		RequestID: protocol.NewRequestID(),
		Protocol:  protocolForPort(dst.Port()),
		Flags:     protocol.FlagRouteMode,
		ClientID:  e.clientID.Load(),
		ServiceID: routeID,
	}
	h.SetSource(src)
	h.SetDest(dst)
	// The server now waits for the agent's ACK before acknowledging the
	// visitor stream, so allow for the agent's header + target dial timeout.
	_ = stream.SetDeadline(time.Now().Add(25 * time.Second))
	if err := h.WriteHeader(stream); err != nil {
		_ = stream.Close()
		e.triggerReconnect("发送业务流头部失败: " + err.Error())
		return fail(err)
	}
	code, err := protocol.ReadAck(stream)
	if err != nil {
		_ = stream.Close()
		e.triggerReconnect("业务流握手超时或中断: " + err.Error())
		return fail(err)
	}
	_ = stream.SetDeadline(time.Time{})
	if code != 0 {
		_ = stream.Close()
		if code == protocol.ErrClientOffline || code == protocol.ErrInternal {
			e.triggerReconnect(fmt.Sprintf("被控端不可用 (%d)", code))
		}
		return fail(fmt.Errorf("tunnel rejected stream: %s (%d)", protocol.ErrorMessage(code), code))
	}
	e.logger.Debug("访问端业务流已建立", "request_id", h.RequestID, "dst", dst)
	e.active.Add(1)
	return &countedConn{Conn: stream, onClose: func(d int64) { e.active.Add(d) }}, nil
}

type countedConn struct {
	net.Conn
	onClose func(int64)
	once    sync.Once
}

func (c *countedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.onClose(-1) })
	return err
}

func protocolForPort(port uint16) protocol.Protocol {
	switch port {
	case 80, 8080, 8443, 8000, 8888:
		return protocol.ProtoHTTP
	case 22:
		return protocol.ProtoSSH
	case 5900, 3389:
		return protocol.ProtoVNC
	default:
		return protocol.ProtoRawTCP
	}
}

// parseAddrPort is a helper used in tests and config validation.
func parseAddrPort(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		host, port, splitErr := net.SplitHostPort(s)
		if splitErr != nil {
			return netip.AddrPort{}, err
		}
		p, convErr := strconv.Atoi(port)
		if convErr != nil || p < 1 || p > 65535 {
			return netip.AddrPort{}, err
		}
		addr, addrErr := netip.ParseAddr(host)
		if addrErr != nil {
			return netip.AddrPort{}, addrErr
		}
		return netip.AddrPortFrom(addr, uint16(p)), nil
	}
	return ap, nil
}
