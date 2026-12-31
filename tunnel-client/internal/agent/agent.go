// Package agent implements the zero-privilege controlled-end daemon.
package agent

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
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"

	"tunnel-client/internal/forward"
	"tunnel-client/internal/protocol"
	"tunnel-client/internal/transport"
)

// agentVersion is injected at build time via -ldflags "-X tunnel-client/internal/agent.agentVersion=...".
var agentVersion = "0.2.0"

// Agent is the single controlled-end instance running on this client.
type Agent struct {
	cfg    *Config
	logger *slog.Logger
	tlsCfg *tls.Config

	stopCh chan struct{}
	wg     sync.WaitGroup
	mu     sync.Mutex
	ctrlMu sync.Mutex // serializes length-prefixed control writes across goroutines
	sess   *yamux.Session
	ctrl   net.Conn

	clientID  atomic.Uint32
	connected atomic.Bool // true once HELLO_ACK was received; consumed by run() on disconnect
	errMu     sync.RWMutex
	lastErr   string
	regMu     sync.RWMutex
	routes    map[string]protocol.Route
	services  map[string]protocol.Service
	routeIDs  map[string]uint32
	svcIDs    map[string]uint32

	fileTransfer FileTransferConfig
	p2p          *p2pState

	hostID    string
	token     string
	stateFile string
}

// New validates the configuration and constructs an Agent.
func New(cfg *Config) (*Agent, error) {
	if cfg == nil {
		return nil, errors.New("agent config is required")
	}
	c := *cfg
	if err := c.normalize(); err != nil {
		return nil, err
	}
	if c.Server.Address == "" {
		return nil, errors.New("server.address is required")
	}
	hostID, token, stateFile, err := resolveIdentity(&c)
	if err != nil {
		return nil, err
	}
	var caPEM []byte
	if c.Server.CACert != "" {
		b, err := os.ReadFile(c.Server.CACert)
		if err != nil {
			return nil, fmt.Errorf("read ca_file: %w", err)
		}
		caPEM = b
	}
	tlsCfg, err := transport.ClientTLSConfig(caPEM, c.Server.InsecureSkipVerify)
	if err != nil {
		return nil, err
	}
	return &Agent{
		cfg:          &c,
		logger:       slog.Default(),
		tlsCfg:       tlsCfg,
		stopCh:       make(chan struct{}),
		routes:       make(map[string]protocol.Route),
		services:     make(map[string]protocol.Service),
		routeIDs:     make(map[string]uint32),
		svcIDs:       make(map[string]uint32),
		fileTransfer: c.FileTransfer,
		hostID:       hostID,
		token:        token,
		stateFile:    stateFile,
	}, nil
}

// HostID returns the controlled-end host identifier reported to the server.
func (a *Agent) HostID() string { return a.hostID }

// Token returns the pairing token reported to the server.
func (a *Agent) Token() string { return a.token }

// StateFile returns the identity state file path, or "" when the identity was
// supplied explicitly and never persisted by the agent.
func (a *Agent) StateFile() string { return a.stateFile }

// writeControl serializes a complete length-prefixed control frame.
func (a *Agent) writeControl(ctrl net.Conn, msg protocol.Message) error {
	a.ctrlMu.Lock()
	defer a.ctrlMu.Unlock()
	return protocol.WriteMessage(ctrl, msg)
}

// SetLogger overrides the logger used by the agent.
func (a *Agent) SetLogger(l *slog.Logger) {
	if l != nil {
		a.logger = l
	}
}

// ClientID returns the server-assigned client ID, or 0 while disconnected.
func (a *Agent) ClientID() uint32 { return a.clientID.Load() }

// LastError returns the most recent login/connection failure, or "" once the
// agent is connected. It lets the GUI explain why an "started" agent is not
// showing up in the server's client list.
func (a *Agent) LastError() string {
	a.errMu.RLock()
	defer a.errMu.RUnlock()
	return a.lastErr
}

func (a *Agent) setLastError(err error) {
	a.errMu.Lock()
	if err == nil {
		a.lastErr = ""
	} else {
		a.lastErr = err.Error()
	}
	a.errMu.Unlock()
}

// WaitConnected blocks until the server assigns a ClientID (HELLO_ACK) or the
// connection attempt fails. It avoids reporting success for an agent that only
// started its background loop but never actually reached the server.
func (a *Agent) WaitConnected(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if a.clientID.Load() != 0 {
			return nil
		}
		if msg := a.LastError(); msg != "" {
			return errors.New(msg)
		}
		select {
		case <-a.stopCh:
			return errStopped
		case <-time.After(50 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			if a.clientID.Load() != 0 {
				return nil
			}
			if msg := a.LastError(); msg != "" {
				return errors.New(msg)
			}
			return fmt.Errorf("等待服务端握手超时（%s）", timeout)
		}
	}
}

// Start launches the connection/reconnect loop in the background.
func (a *Agent) Start() {
	a.logger.Info("被控端启动", "host_id", a.hostID, "server", a.cfg.Server.Address, "state_file", a.stateFile)
	a.startP2P()
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		a.run()
	}()
}

// Stop terminates the agent and closes its tunnel session.
func (a *Agent) Stop() {
	select {
	case <-a.stopCh:
		return
	default:
		close(a.stopCh)
	}
	a.mu.Lock()
	if a.sess != nil {
		_ = a.sess.Close()
		a.sess = nil
	}
	if a.ctrl != nil {
		_ = a.ctrl.Close()
		a.ctrl = nil
	}
	a.mu.Unlock()
	a.stopP2P()
	a.wg.Wait()
	a.clientID.Store(0)
	a.connected.Store(false)
	a.logger.Info("被控端已停止")
}

// Connected reports whether the agent currently holds a registered tunnel.
func (a *Agent) Connected() bool { return a.clientID.Load() != 0 && !a.stopped() }

func controlReadDeadline(hb time.Duration) time.Duration {
	deadline := 3 * hb
	if deadline < 3*time.Second {
		deadline = 3 * time.Second
	}
	return deadline
}

func (a *Agent) run() {
	backoff := a.cfg.Client.ReconnectMin
	attempts := 0
	for {
		select {
		case <-a.stopCh:
			return
		default:
		}
		err := a.connectOnce()
		if errors.Is(err, errStopped) {
			return
		}
		// Only consecutive failed *connection attempts* should escalate the
		// backoff. A drop of an established session resets it so the agent
		// reconnects immediately on an unstable network.
		if err == nil || a.connected.Swap(false) {
			backoff = a.cfg.Client.ReconnectMin
			attempts = 0
		} else {
			attempts++
			if attempts > 1 {
				a.logger.Info("被控端等待重连", "attempt", attempts, "delay", backoff, "last_err", err)
			}
		}
		select {
		case <-a.stopCh:
			return
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > a.cfg.Client.ReconnectMax {
			backoff = a.cfg.Client.ReconnectMax
		}
	}
}

var errStopped = errors.New("agent stopped")

func (a *Agent) stopped() bool {
	select {
	case <-a.stopCh:
		return true
	default:
		return false
	}
}

func (a *Agent) login() (string, error) {
	body, err := json.Marshal(map[string]string{
		"host_id":     a.hostID,
		"token":       a.token,
		"client_name": a.cfg.Client.Name,
		"os":          runtime.GOOS,
		"arch":        runtime.GOARCH,
		"version":     agentVersion,
	})
	if err != nil {
		return "", err
	}
	url := transport.HTTPBase(a.cfg.Server.Address) + "/api/v1/agent/login"
	client := &http.Client{Transport: transport.HTTPClient(a.tlsCfg).Transport, Timeout: 15 * time.Second}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("agent login: %w", err)
	}
	defer resp.Body.Close()
	var out struct {
		Code    uint32 `json:"code"`
		Message string `json:"message"`
		Data    struct {
			HostID      string `json:"host_id"`
			ClientID    uint32 `json:"client_id"`
			AccessToken string `json:"access_token"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("decode agent login: %w", err)
	}
	if out.Code != 0 || out.Data.AccessToken == "" {
		return "", fmt.Errorf("agent login failed (%d): %s", out.Code, out.Message)
	}
	return out.Data.AccessToken, nil
}

func (a *Agent) connectOnce() (retErr error) {
	a.logger.Info("被控端正在连接服务端", "server", a.cfg.Server.Address, "host_id", a.hostID)
	jwt, err := a.login()
	if err != nil {
		a.setLastError(err)
		a.logger.Warn("被控端登录服务端失败", "err", err)
		return err
	}
	url := transport.WSSBase(a.cfg.Server.Address) + "/tunnel/agent"
	sess, _, err := transport.DialWSS(url, "Bearer "+jwt, a.tlsCfg, true)
	if err != nil {
		a.setLastError(err)
		a.logger.Warn("被控端建立隧道连接失败", "err", err)
		return err
	}
	a.mu.Lock()
	a.sess = sess
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		if a.sess == sess {
			a.sess = nil
		}
		if a.ctrl != nil {
			_ = a.ctrl.Close()
			a.ctrl = nil
		}
		a.mu.Unlock()
		_ = sess.Close()
		a.clearP2PPending()
		cid := a.clientID.Load()
		a.clientID.Store(0)
		if !a.stopped() {
			reason := retErr
			if reason == nil {
				reason = errors.New("tunnel closed")
			}
			disconnectErr := fmt.Errorf("被控端与服务端断开连接: %w", reason)
			a.setLastError(disconnectErr)
			a.logger.Warn("被控端已断开连接", "client_id", cid, "server", a.cfg.Server.Address, "err", reason)
		}
	}()
	if a.stopped() {
		return errStopped
	}

	ctrl, err := sess.OpenStream()
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.ctrl = ctrl
	a.mu.Unlock()
	defer ctrl.Close()
	hello, err := protocol.ReadMessage(ctrl)
	if err != nil {
		a.setLastError(fmt.Errorf("read HELLO_ACK: %w", err))
		return fmt.Errorf("read HELLO_ACK: %w", err)
	}
	if hello.Type == "ERROR" {
		err := fmt.Errorf("server rejected agent: %s", hello.Message)
		a.setLastError(err)
		return err
	}
	if hello.Type != "HELLO_ACK" {
		err := fmt.Errorf("unexpected handshake message: %s", hello.Type)
		a.setLastError(err)
		return err
	}
	if hello.ClientID != 0 {
		a.clientID.Store(hello.ClientID)
	}
	a.connected.Store(true)
	a.setLastError(nil)
	a.logger.Info("被控端已连接服务端", "client_id", a.clientID.Load(), "host_id", a.hostID, "server", a.cfg.Server.Address)

	hb := a.cfg.Client.HeartbeatInterval
	a.initRegistrations(ctrl)
	a.sendP2PRegister(ctrl)

	controlDone := make(chan struct{})
	go func() {
		defer close(controlDone)
		defer func() { _ = sess.Close() }()
		a.controlLoop(ctrl, hb)
	}()
	go func() {
		a.keepAlive(ctrl, hb)
		_ = sess.Close()
	}()

	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			_ = sess.Close()
			<-controlDone
			return err
		}
		go a.handleStream(stream)
	}
}

func (a *Agent) initRegistrations(ctrl net.Conn) {
	a.regMu.Lock()
	for _, s := range a.cfg.Services {
		a.services[s.Name] = s
	}
	for _, r := range a.cfg.Routes {
		a.routes[r.Name] = r
	}
	a.regMu.Unlock()
	if len(a.cfg.Services) > 0 {
		if err := a.writeControl(ctrl, protocol.Message{Type: "SERVICE_REGISTER", Services: a.cfg.Services}); err != nil {
			a.logger.Warn("send SERVICE_REGISTER failed", "err", err)
		}
	}
	if len(a.cfg.Routes) > 0 {
		if err := a.writeControl(ctrl, protocol.Message{Type: "ROUTE_REGISTER", Routes: a.cfg.Routes}); err != nil {
			a.logger.Warn("send ROUTE_REGISTER failed", "err", err)
		}
	}
}

func (a *Agent) controlLoop(ctrl net.Conn, hb time.Duration) {
	deadline := controlReadDeadline(hb)
	_ = ctrl.SetReadDeadline(time.Now().Add(deadline))
	for {
		msg, err := protocol.ReadMessage(ctrl)
		if err != nil {
			if !a.stopped() {
				a.logger.Warn("被控端控制通道断开", "err", err)
			}
			return
		}
		_ = ctrl.SetReadDeadline(time.Now().Add(deadline))
		switch msg.Type {
		case "PONG":
		case "PING":
			_ = a.writeControl(ctrl, protocol.Message{Type: "PONG", TimestampMs: msg.TimestampMs})
		case "HELLO_ACK":
			if msg.ClientID != 0 {
				a.clientID.Store(msg.ClientID)
			}
		case "SERVICE_REGISTER_ACK":
			a.regMu.Lock()
			for _, r := range msg.Results {
				if r.ServiceID != 0 {
					a.svcIDs[r.Name] = r.ServiceID
				}
				if r.Error != "" {
					a.logger.Warn("service register rejected", "name", r.Name, "err", r.Error)
				} else {
					a.logger.Info("service registered", "name", r.Name, "service_id", r.ServiceID, "public_port", r.PublicPort)
				}
			}
			a.regMu.Unlock()
		case "ROUTE_REGISTER_ACK":
			a.regMu.Lock()
			for _, r := range msg.Results {
				if r.RouteID != 0 {
					a.routeIDs[r.Name] = r.RouteID
				}
				if r.Error != "" {
					a.logger.Warn("route register rejected", "name", r.Name, "err", r.Error)
				}
			}
			a.regMu.Unlock()
		case "P2P_PREPARE":
			a.handleP2PPrepare(ctrl, msg)
		case "ERROR":
			a.logger.Warn("server control error", "code", msg.Code, "message", msg.Message)
		}
	}
}

func (a *Agent) keepAlive(ctrl net.Conn, hb time.Duration) {
	ticker := time.NewTicker(hb)
	defer ticker.Stop()
	for {
		select {
		case <-a.stopCh:
			return
		case <-ticker.C:
			if err := a.writeControl(ctrl, protocol.Message{Type: "PING", TimestampMs: time.Now().UnixMilli()}); err != nil {
				return
			}
		}
	}
}

func (a *Agent) handleStream(stream net.Conn) {
	defer stream.Close()
	_ = stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	h, err := protocol.ReadHeader(stream)
	if err != nil {
		a.logger.Debug("被控端读取业务流头部失败", "err", err)
		return
	}
	_ = stream.SetReadDeadline(time.Time{})
	if cid := a.clientID.Load(); cid != 0 && h.ClientID != cid {
		_ = protocol.WriteAck(stream, protocol.ErrTargetNotAllowed)
		a.logger.Warn("被控端拒绝业务流（ClientID 不匹配）", "request_id", h.RequestID, "dst", h.DestAddr(), "port", h.DstPort)
		return
	}
	if h.Protocol == protocol.ProtoFileTransfer || h.IsFileTransfer() {
		if !h.IsFileTransfer() || h.Protocol != protocol.ProtoFileTransfer || h.IsRouteMode() || h.ServiceID != 0 || h.IsP2P() {
			_ = protocol.WriteAck(stream, protocol.ErrProtoMismatch)
			a.logger.Warn("被控端拒绝文件流（头部组合非法）", "request_id", h.RequestID, "proto", h.Protocol, "flags", h.Flags)
			return
		}
		if !a.fileTransfer.IsEnabled() {
			_ = protocol.WriteAck(stream, protocol.ErrFileDisabled)
			a.logger.Warn("被控端拒绝文件流（文件接收已禁用）", "request_id", h.RequestID)
			return
		}
		if err := protocol.WriteAck(stream, 0); err != nil {
			a.logger.Warn("被控端文件流确认失败", "request_id", h.RequestID, "err", err)
			return
		}
		a.handleFileTransfer(stream, h)
		return
	}
	var target string
	var idle time.Duration
	if h.IsRouteMode() {
		target, idle, err = a.authorizeRoute(h)
	} else {
		target, idle, err = a.authorizeService(h)
	}
	if err != nil {
		_ = protocol.WriteAck(stream, errCode(err))
		a.logger.Warn("被控端拒绝业务流", "request_id", h.RequestID, "dst", h.DestAddr(), "port", h.DstPort, "err", err)
		return
	}
	local, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		_ = protocol.WriteAck(stream, protocol.ErrDialFailed)
		a.logger.Warn("被控端连接内网目标失败", "request_id", h.RequestID, "target", target, "err", err)
		return
	}
	defer local.Close()
	if err := protocol.WriteAck(stream, 0); err != nil {
		a.logger.Warn("被控端业务流确认失败", "request_id", h.RequestID, "target", target, "err", err)
		return
	}
	a.logger.Debug("被控端业务流已建立", "request_id", h.RequestID, "target", target)
	in, out := forward.Relay(stream, local, idle)
	a.logger.Debug("被控端业务流已关闭", "request_id", h.RequestID, "dst", h.DestAddr(), "port", h.DstPort, "bytes_in", in, "bytes_out", out)
	a.reportStream(h, in, out)
}

type rejectError struct {
	code uint32
	msg  string
}

func (e *rejectError) Error() string { return e.msg }

func errCode(err error) uint32 {
	var re *rejectError
	if errors.As(err, &re) {
		return re.code
	}
	return protocol.ErrInternal
}

func (a *Agent) authorizeRoute(h *protocol.StreamHeader) (string, time.Duration, error) {
	a.regMu.RLock()
	defer a.regMu.RUnlock()
	for _, r := range a.routes {
		if !r.Enabled {
			continue
		}
		if id, ok := a.routeIDs[r.Name]; ok && id != h.ServiceID {
			continue
		}
		prefix, err := netip.ParsePrefix(r.CIDR)
		if err != nil || !prefix.Contains(h.DestAddr()) {
			continue
		}
		if !protocol.PortAllowed(r.PortPolicy, r.Ports, int(h.DstPort)) {
			return "", 0, &rejectError{protocol.ErrRouteNotAllowed, "port denied by route policy"}
		}
		return net.JoinHostPort(h.DestAddr().String(), fmt.Sprint(h.DstPort)), forward.IdleTimeout("raw_tcp", h.DstPort), nil
	}
	return "", 0, &rejectError{protocol.ErrRouteNotAllowed, "destination not in declared routes"}
}

func (a *Agent) authorizeService(h *protocol.StreamHeader) (string, time.Duration, error) {
	a.regMu.RLock()
	defer a.regMu.RUnlock()
	for _, s := range a.services {
		if !s.Enabled {
			continue
		}
		if id, ok := a.svcIDs[s.Name]; ok && id != h.ServiceID {
			continue
		}
		host := s.LocalIP
		if host == "" {
			host = "127.0.0.1"
		}
		if host != h.DestAddr().String() || s.LocalPort != int(h.DstPort) {
			continue
		}
		if want := serviceProtocol(s.Protocol); want != 0 && want != h.Protocol {
			return "", 0, &rejectError{protocol.ErrProtoMismatch, "protocol mismatch"}
		}
		idle := forward.IdleTimeout(s.Protocol, h.DstPort)
		return net.JoinHostPort(host, fmt.Sprint(s.LocalPort)), idle, nil
	}
	return "", 0, &rejectError{protocol.ErrTargetNotAllowed, "destination not in exposed services"}
}

func serviceProtocol(name string) protocol.Protocol {
	switch name {
	case "http":
		return protocol.ProtoHTTP
	case "ssh":
		return protocol.ProtoSSH
	case "vnc":
		return protocol.ProtoVNC
	case "raw_tcp":
		return protocol.ProtoRawTCP
	default:
		return 0
	}
}

func (a *Agent) reportStream(h *protocol.StreamHeader, in, out int64) {
	a.mu.Lock()
	ctrl := a.ctrl
	a.mu.Unlock()
	if ctrl == nil {
		return
	}
	_ = a.writeControl(ctrl, protocol.Message{
		Type:       "STREAM_REPORT",
		RequestID:  h.RequestID,
		BytesIn:    in,
		BytesOut:   out,
		DurationMs: 0,
	})
}
