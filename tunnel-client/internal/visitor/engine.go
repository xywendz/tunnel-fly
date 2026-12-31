package visitor

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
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

	clientID atomic.Uint32
	active   atomic.Int64
	routesMu sync.RWMutex
	routes   []protocol.Route
	addrsMu  sync.Mutex
	localAddrs []string

	routeMgr RouteManager
	tunDev   tun.Device
	tun      *tunStack
	listeners []net.Listener

	rateMu    sync.Mutex
	rateCount int
	rateStart time.Time
}

// RouteManager installs and clears the effective split routes on the host.
type RouteManager interface {
	Apply([]protocol.Route) error
	Clear() error
}

// NoopRouteManager skips OS route changes (used for local-listener mode and tests).
type NoopRouteManager struct{}

func (NoopRouteManager) Apply([]protocol.Route) error { return nil }
func (NoopRouteManager) Clear() error                  { return nil }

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
	e := &Engine{
		cfg:      &c,
		logger:   slog.Default(),
		tlsCfg:   tlsCfg,
		stopCh:   make(chan struct{}),
		routeMgr: newRouteManager(c.TunName, slog.Default()),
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
	return nil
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
	for {
		if e.stopped() {
			return
		}
		err := e.connectOnce()
		if errors.Is(err, errStopped) {
			return
		}
		if err == nil {
			backoff = time.Second
		}
		select {
		case <-e.stopCh:
			return
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > 60*time.Second {
			backoff = 60 * time.Second
		}
	}
}

var errStopped = errors.New("visitor stopped")

func (e *Engine) login() (string, error) {
	body, _ := json.Marshal(map[string]string{
		"username": e.cfg.Auth.Username,
		"password": e.cfg.Auth.Password,
		"token":    e.cfg.Auth.Token,
	})
	url := transport.HTTPBase(e.cfg.Server.Address) + "/api/v1/visitor/login"
	client := &http.Client{Transport: transport.HTTPClient(e.tlsCfg).Transport, Timeout: 15 * time.Second}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("visitor login: %w", err)
	}
	defer resp.Body.Close()
	var out struct {
		Code    uint32 `json:"code"`
		Message string `json:"message"`
		Data    struct {
			ClientID    uint32 `json:"client_id"`
			AccessToken string `json:"access_token"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("decode visitor login: %w", err)
	}
	if out.Code != 0 || out.Data.AccessToken == "" {
		return "", fmt.Errorf("visitor login failed (%d): %s", out.Code, out.Message)
	}
	return out.Data.AccessToken, nil
}

func (e *Engine) connectOnce() error {
	jwt, err := e.login()
	if err != nil {
		e.logger.Warn("visitor login failed", "err", err)
		return err
	}
	url := transport.WSSBase(e.cfg.Server.Address) + "/tunnel/visitor"
	sess, _, err := transport.DialWSS(url, "Bearer "+jwt, e.tlsCfg, true)
	if err != nil {
		e.logger.Warn("dial visitor tunnel failed", "err", err)
		return err
	}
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
		e.clientID.Store(0)
	}()
	if e.stopped() {
		return errStopped
	}

	ctrl, err := sess.OpenStream()
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.ctrl = ctrl
	e.mu.Unlock()
	defer ctrl.Close()
	if err := protocol.WriteMessage(ctrl, protocol.Message{
		Type:          "VISITOR_HELLO",
		TunMTU:        e.cfg.MTU,
		ClientVersion: visitorVersion,
	}); err != nil {
		return err
	}
	hello, err := protocol.ReadMessage(ctrl)
	if err != nil {
		return fmt.Errorf("read VISITOR_HELLO_ACK: %w", err)
	}
	if hello.Type == "ERROR" {
		return fmt.Errorf("server rejected visitor: %s", hello.Message)
	}
	if hello.Type != "VISITOR_HELLO_ACK" {
		return fmt.Errorf("unexpected handshake message: %s", hello.Type)
	}
	e.clientID.Store(hello.ClientID)
	e.setRoutes(hello.Routes)
	if err := e.routeMgr.Apply(hello.Routes); err != nil {
		e.logger.Warn("install split routes failed", "err", err)
	}
	e.logger.Info("visitor connected", "client_id", hello.ClientID, "routes", len(hello.Routes))

	hb := e.cfg.HeartbeatInterval
	if hello.HeartbeatIntervalMs > 0 {
		hb = time.Duration(hello.HeartbeatIntervalMs) * time.Millisecond
	}
	controlDone := make(chan struct{})
	go func() {
		defer close(controlDone)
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
	deadline := 3 * hb
	_ = ctrl.SetReadDeadline(time.Now().Add(deadline))
	for {
		msg, err := protocol.ReadMessage(ctrl)
		if err != nil {
			return
		}
		_ = ctrl.SetReadDeadline(time.Now().Add(deadline))
		switch msg.Type {
		case "PONG":
		case "PING":
			_ = protocol.WriteMessage(ctrl, protocol.Message{Type: "PONG", TimestampMs: msg.TimestampMs})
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
		case "ERROR":
			e.logger.Warn("server control error", "code", msg.Code, "message", msg.Message)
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
			if err := protocol.WriteMessage(ctrl, protocol.Message{Type: "PING", TimestampMs: time.Now().UnixMilli()}); err != nil {
				return
			}
		}
	}
}

func (e *Engine) allowNewStream() bool {
	if int(e.active.Load()) >= e.cfg.MaxStreams {
		return false
	}
	now := time.Now()
	e.rateMu.Lock()
	defer e.rateMu.Unlock()
	if now.Sub(e.rateStart) >= time.Second {
		e.rateStart = now
		e.rateCount = 0
	}
	if e.rateCount >= e.cfg.NewStreamsPerSec {
		return false
	}
	e.rateCount++
	return true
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
	if !e.allowNewStream() {
		return nil, errors.New("visitor stream quota or rate limit exceeded")
	}
	routeID, _, _, ok := e.matchRoute(dst)
	if !ok {
		return nil, fmt.Errorf("destination %s not in effective routes", dst)
	}
	e.mu.Lock()
	sess := e.sess
	e.mu.Unlock()
	if sess == nil || sess.IsClosed() {
		return nil, errors.New("visitor tunnel is disconnected (fail-closed)")
	}
	stream, err := sess.OpenStream()
	if err != nil {
		return nil, err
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
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	if err := h.WriteHeader(stream); err != nil {
		_ = stream.Close()
		return nil, err
	}
	code, err := protocol.ReadAck(stream)
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	_ = stream.SetDeadline(time.Time{})
	if code != 0 {
		_ = stream.Close()
		return nil, fmt.Errorf("tunnel rejected stream: %s (%d)", protocol.ErrorMessage(code), code)
	}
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
