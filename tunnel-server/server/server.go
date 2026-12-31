// Package server implements the tunnel gateway, session registry and admin REST API.
package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tunnel-server/acl"
	"tunnel-server/auth"
	"tunnel-server/forward"
	"tunnel-server/protocol"
	"tunnel-server/store"
	"tunnel-server/transport"

	"github.com/hashicorp/yamux"
)

type AgentSession struct {
	ClientID        uint32
	UserID          int64
	TokenID         int64
	TokenHash       string
	SessionID       string
	Session         *yamux.Session
	RemoteIP        string
	Services        map[uint32]*store.Service
	Routes          map[uint32]*store.Route
	PublicListeners map[int]net.Listener
	ActiveStreams   atomic.Int64

	// P2P endpoint registration and control-stream access for signaling.
	ctrlMu        sync.Mutex
	ctrl          *controlConn
	p2pMu         sync.Mutex
	p2pCertFP     string
	p2pVersion    int
	p2pEndpoints  []string
	p2pAckWaiters map[string]chan protocol.Message
}

// controlConn serializes length-prefixed JSON control writes from the
// heartbeat goroutine and the main control loop (WriteMessage performs two
// separate Write calls, so a net.Conn-level mutex is not enough).
type controlConn struct {
	net.Conn
	mu sync.Mutex
}

func (c *controlConn) writeMessage(msg protocol.Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return protocol.WriteMessage(c.Conn, msg)
}

type VisitorSession struct {
	ID            string
	UserID        int64
	TokenID       int64
	TokenHash     string
	ClientID      uint32
	RemoteIP      string
	AccessMode    string
	StartedAt     time.Time
	Session       *yamux.Session
	ctrlMu        sync.Mutex // protects control and serializes control writes
	control       net.Conn
	ActiveStreams atomic.Int64
}

func (v *VisitorSession) setControl(ctrl net.Conn) {
	v.ctrlMu.Lock()
	v.control = ctrl
	v.ctrlMu.Unlock()
}

func (v *VisitorSession) controlConn() net.Conn {
	v.ctrlMu.Lock()
	defer v.ctrlMu.Unlock()
	return v.control
}

func (v *VisitorSession) sendControl(msg protocol.Message) error {
	v.ctrlMu.Lock()
	defer v.ctrlMu.Unlock()
	if v.control == nil {
		return fmt.Errorf("visitor control stream closed")
	}
	return protocol.WriteMessage(v.control, msg)
}

type Server struct {
	cfg       Config
	st        *store.Store
	acl       *acl.Engine
	allocator *PortAllocator
	pepper    string
	jwtSecret string
	logger    *slog.Logger

	mu           sync.RWMutex
	agents       map[uint32]*AgentSession
	visitors     map[string]*VisitorSession
	p2pMu        sync.Mutex
	p2pSessions  map[string]*p2pSession
	httpSrv      *http.Server
	listener     net.Listener
	listenerAddr string
	routeVersion int64
}

func New(cfg Config) (*Server, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "0.0.0.0:443"
	}
	// Explicit IPv4 wildcard so a bare ":port" never binds [::] (IPv6-only
	// on hosts with IPV6_V6ONLY=1 or IPv6 disabled).
	if strings.HasPrefix(cfg.ListenAddr, ":") {
		cfg.ListenAddr = "0.0.0.0" + cfg.ListenAddr
	}
	if cfg.DBPath == "" {
		cfg.DBPath = "data/tunnel-server.db"
	}
	if cfg.PortStart == 0 {
		cfg.PortStart = 10000
	}
	if cfg.PortEnd == 0 {
		cfg.PortEnd = 60000
	}
	if cfg.HeartbeatInterval == 0 {
		cfg.HeartbeatInterval = 15 * time.Second
	}
	if cfg.MaxStreamsPerClient == 0 {
		cfg.MaxStreamsPerClient = 10000
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return nil, err
	}
	pepper, err := st.EnsurePepper()
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	secret, err := st.GetSetting("jwt_secret")
	if err != nil || secret == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			_ = st.Close()
			return nil, err
		}
		secret = hex.EncodeToString(b)
		if err := st.SetSetting("jwt_secret", secret); err != nil {
			_ = st.Close()
			return nil, err
		}
	}
	if cfg.JWTSecret != "" {
		secret = cfg.JWTSecret
	}
	s := &Server{
		cfg:         cfg,
		st:          st,
		acl:         acl.New(st),
		allocator:   NewPortAllocator(cfg.PortStart, cfg.PortEnd),
		pepper:      pepper,
		jwtSecret:   secret,
		logger:      slog.Default(),
		agents:      make(map[uint32]*AgentSession),
		visitors:    make(map[string]*VisitorSession),
		p2pSessions: make(map[string]*p2pSession),
	}
	if err := s.bootstrapAdmin(); err != nil {
		_ = st.Close()
		return nil, err
	}
	return s, nil
}

func (s *Server) bootstrapAdmin() error {
	users, err := s.st.ListUsers()
	if err != nil {
		return err
	}
	if len(users) > 0 {
		return nil
	}
	pass := s.cfg.AdminPassword
	if pass == "" {
		b := make([]byte, 12)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		pass = hex.EncodeToString(b)[:16]
		s.logger.Warn("generated initial admin password", "username", s.cfg.AdminUser, "password", pass)
	}
	hash, err := auth.HashPassword(pass)
	if err != nil {
		return err
	}
	return s.st.CreateUser(&store.User{Username: s.cfg.AdminUser, PasswordHash: hash, Role: "admin"})
}

func (s *Server) Store() *store.Store      { return s.st }
func (s *Server) Config() Config           { return s.cfg }
func (s *Server) Addr() string             { return s.listenerAddr }
func (s *Server) BaseURL() string          { return "wss://" + s.listenerAddr }
func (s *Server) SetLogger(l *slog.Logger) { s.logger = l }

func (s *Server) Start() error {
	cert, err := tls.LoadX509KeyPair(s.cfg.CertFile, s.cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("load TLS certificate: %w", err)
	}
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	s.listenerAddr = ln.Addr().String()
	tlsLn := tls.NewListener(ln, transport.ServerTLSConfig(cert))
	s.httpSrv = &http.Server{Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second}
	s.listener = tlsLn
	s.logger.Info("tunnel server listening", "addr", s.listenerAddr)
	return s.httpSrv.Serve(tlsLn)
}

func (s *Server) Close() error {
	if s.httpSrv != nil {
		_ = s.httpSrv.Shutdown(context.Background())
	}
	s.allocator.ReleaseAll()
	s.mu.Lock()
	for _, a := range s.agents {
		_ = a.Session.Close()
	}
	for _, v := range s.visitors {
		_ = v.Session.Close()
	}
	s.mu.Unlock()
	return s.st.Close()
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 0, "ok", map[string]any{"status": "ok"}) })
	mux.HandleFunc("POST /api/v1/auth/login", s.apiAuthLogin)
	mux.HandleFunc("GET /api/v1/settings", s.auth(s.apiGetSettings))
	mux.HandleFunc("PUT /api/v1/settings", s.admin(s.apiPutSettings))
	mux.HandleFunc("GET /api/v1/users", s.auth(s.apiListUsers))
	mux.HandleFunc("POST /api/v1/users", s.admin(s.apiCreateUser))
	mux.HandleFunc("PUT /api/v1/users/{id}", s.admin(s.apiUpdateUser))
	mux.HandleFunc("DELETE /api/v1/users/{id}", s.admin(s.apiDeleteUser))
	mux.HandleFunc("GET /api/v1/clients", s.auth(s.apiListClients))
	mux.HandleFunc("DELETE /api/v1/clients/{id}", s.admin(s.apiDeleteClient))
	mux.HandleFunc("POST /api/v1/clients/{id}/disconnect", s.admin(s.apiDisconnectClient))
	mux.HandleFunc("GET /api/v1/clients/{id}/services", s.auth(s.apiClientServices))
	mux.HandleFunc("GET /api/v1/clients/{id}/routes", s.auth(s.apiClientRoutes))
	mux.HandleFunc("GET /api/v1/clients/{id}/token", s.admin(s.apiClientToken))
	mux.HandleFunc("GET /api/v1/visitors", s.auth(s.apiListVisitors))
	mux.HandleFunc("POST /api/v1/visitors/{id}/disconnect", s.admin(s.apiDisconnectVisitor))
	mux.HandleFunc("GET /api/v1/audit", s.auth(s.apiAudit))
	mux.HandleFunc("GET /api/v1/stats/overview", s.auth(s.apiStats))
	mux.HandleFunc("POST /api/v1/agent/login", s.apiAgentLogin)
	mux.HandleFunc("GET /tunnel/agent", s.handleAgentWSS)
	mux.HandleFunc("POST /api/v1/visitor/login", s.apiVisitorLogin)
	mux.HandleFunc("GET /tunnel/visitor", s.handleVisitorWSS)
	// Optional static hosting of tunnel-admin/dist (front-end/back-end separated by default)
	if s.cfg.WebDir != "" {
		mux.HandleFunc("/", s.serveStaticSPA)
	}
	return s.cors(mux)
}

// ---- Authentication helpers ----

func (s *Server) authenticate(r *http.Request) (auth.Claims, error) {
	bearer, err := auth.ParseBearer(r.Header.Get("Authorization"))
	if err != nil {
		return auth.Claims{}, err
	}
	return auth.VerifyJWT(s.jwtSecret, bearer)
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.authenticate(r); err != nil {
			writeJSON(w, protocol.ErrAuthFailed, err.Error(), nil)
			return
		}
		next(w, r)
	}
}

func (s *Server) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := s.authenticate(r)
		if err != nil {
			writeJSON(w, protocol.ErrAuthFailed, err.Error(), nil)
			return
		}
		if c.Role != "admin" && c.Role != "operator" {
			writeJSON(w, protocol.ErrAuthFailed, "admin role required", nil)
			return
		}
		next(w, r)
	}
}

func (s *Server) audit(e store.AuditEntry) {
	if err := s.st.AddAudit(e); err != nil {
		s.logger.Warn("audit write failed", "err", err)
	}
}

func writeJSON(w http.ResponseWriter, code uint32, msg string, data any) {
	w.Header().Set("Content-Type", "application/json")
	if code != 0 {
		w.WriteHeader(http.StatusBadRequest)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "message": msg, "data": data})
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(dst)
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func validCIDR(s string) bool {
	_, err := netip.ParsePrefix(s)
	return err == nil
}

func nullInt64(v int64) sql.NullInt64    { return sql.NullInt64{Int64: v, Valid: true} }
func nullString(v string) sql.NullString { return sql.NullString{String: v, Valid: true} }

// ---- Login endpoints ----

func (s *Server) apiAgentLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		HostID     string `json:"host_id"`
		Token      string `json:"token"`
		ClientName string `json:"client_name"`
		OS         string `json:"os"`
		Arch       string `json:"arch"`
		Version    string `json:"version"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, protocol.ErrAuthFailed, err.Error(), nil)
		return
	}
	hostID, err := protocol.NormalizeHostID(req.HostID)
	if err != nil {
		writeJSON(w, protocol.ErrTokenInvalid, "主机ID格式无效（示例：HOST-1A2B-3C4D-5E6F-7A8B）", nil)
		return
	}
	token := strings.TrimSpace(req.Token)
	if token == "" {
		writeJSON(w, protocol.ErrTokenInvalid, "token 不能为空", nil)
		return
	}
	ownerID, err := s.st.OwnerUserID()
	if err != nil {
		writeJSON(w, protocol.ErrInternal, "no owner user for agent registration: "+err.Error(), nil)
		return
	}
	if req.ClientName == "" {
		req.ClientName = hostID
	}
	tokenHash := auth.HashHostToken(s.pepper, hostID, token)
	tokenEnc, err := auth.EncryptToken(s.pepper, token)
	if err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	c, tok, err := s.st.RegisterAgentClient(hostID, tokenHash, tokenEnc, req.ClientName, req.OS, req.Arch, req.Version, remoteIP(r), ownerID)
	if err != nil {
		if errors.Is(err, store.ErrHostTokenConflict) {
			writeJSON(w, protocol.ErrTokenInvalid, "主机ID已被其他 token 占用，请重新生成被控端身份", nil)
			return
		}
		writeJSON(w, protocol.ErrTokenInvalid, "被控端登记失败: "+err.Error(), nil)
		return
	}
	jwt, err := auth.SignJWT(s.jwtSecret, auth.Claims{
		ClientID: uint32(c.ID), TokenID: tok.ID, Role: "agent", Subject: hostID,
	}, 24*time.Hour)
	if err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	s.audit(store.AuditEntry{ClientID: nullInt64(c.ID), Action: "agent_login", Result: "allow"})
	writeJSON(w, 0, "ok", map[string]any{
		"host_id": hostID, "client_id": c.ID, "token_id": tok.ID,
		"access_token": jwt, "expires_in": 86400,
	})
}

func (s *Server) apiVisitorLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		HostID   string `json:"host_id"`
		Token    string `json:"token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, protocol.ErrAuthFailed, err.Error(), nil)
		return
	}
	u, err := s.st.UserByUsername(req.Username)
	if err != nil || u.Status != "active" || !auth.VerifyPassword(u.PasswordHash, req.Password) {
		s.logger.Warn("visitor login rejected", "reason", "invalid_credentials", "username", req.Username, "remote_ip", remoteIP(r))
		writeJSON(w, protocol.ErrAuthFailed, protocol.ErrorMessage(protocol.ErrAuthFailed), nil)
		return
	}
	hostID, err := protocol.NormalizeHostID(req.HostID)
	if err != nil {
		s.logger.Warn("visitor login rejected", "reason", "invalid_host_id", "host_id", req.HostID, "username", req.Username, "remote_ip", remoteIP(r))
		writeJSON(w, protocol.ErrTokenInvalid, "请输入正确的主机ID（示例：HOST-1A2B-3C4D-5E6F-7A8B）", nil)
		return
	}
	token := strings.TrimSpace(req.Token)
	if token == "" {
		s.logger.Warn("visitor login rejected", "reason", "empty_token", "host_id", hostID, "username", req.Username, "remote_ip", remoteIP(r))
		writeJSON(w, protocol.ErrTokenInvalid, "请输入被控端配对 token", nil)
		return
	}
	client, err := s.st.ClientByHostID(hostID)
	if err != nil {
		s.logger.Warn("visitor login rejected", "reason", "host_not_registered", "host_id", hostID, "username", req.Username, "remote_ip", remoteIP(r))
		writeJSON(w, protocol.ErrTokenInvalid, "主机ID或 token 不正确", nil)
		return
	}
	hash := auth.HashHostToken(s.pepper, hostID, token)
	tok, err := s.st.ValidToken(hash, uint32(client.ID), u.ID)
	if err != nil {
		s.logger.Warn("visitor login rejected", "reason", "token_mismatch", "host_id", hostID, "client_id", client.ID, "username", req.Username, "detail", err.Error(), "remote_ip", remoteIP(r))
		writeJSON(w, protocol.ErrTokenInvalid, "主机ID或 token 不正确", nil)
		return
	}
	clientID := uint32(client.ID)
	s.mu.RLock()
	_, online := s.agents[clientID]
	s.mu.RUnlock()
	if !online {
		s.logger.Warn("visitor login rejected", "reason", "agent_offline", "host_id", hostID, "client_id", clientID, "username", req.Username, "remote_ip", remoteIP(r))
		writeJSON(w, protocol.ErrClientOffline, protocol.ErrorMessage(protocol.ErrClientOffline), nil)
		return
	}
	jwt, err := auth.SignJWT(s.jwtSecret, auth.Claims{
		UserID: u.ID, ClientID: clientID, TokenID: tok.ID, Role: u.Role, Subject: u.Username,
	}, 12*time.Hour)
	if err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	s.audit(store.AuditEntry{UserID: nullInt64(u.ID), ClientID: nullInt64(int64(clientID)), Action: "visitor_login", Result: "allow"})
	writeJSON(w, 0, "ok", map[string]any{
		"client_id": clientID, "client_name": client.Name, "host_id": hostID,
		"token_id": tok.ID, "access_token": jwt, "expires_in": 43200,
	})
}

func (s *Server) apiAuthLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, protocol.ErrAuthFailed, err.Error(), nil)
		return
	}
	u, err := s.st.UserByUsername(req.Username)
	if err != nil || u.Status != "active" || !auth.VerifyPassword(u.PasswordHash, req.Password) {
		writeJSON(w, protocol.ErrAuthFailed, protocol.ErrorMessage(protocol.ErrAuthFailed), nil)
		return
	}
	jwt, err := auth.SignJWT(s.jwtSecret, auth.Claims{UserID: u.ID, Role: u.Role, Subject: u.Username}, 12*time.Hour)
	if err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	writeJSON(w, 0, "ok", map[string]any{"access_token": jwt, "role": u.Role, "expires_in": 43200})
}

// ---- Agent WSS gateway ----

func (s *Server) handleAgentWSS(w http.ResponseWriter, r *http.Request) {
	c, err := s.authenticate(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	up := transport.Upgrader()
	ws, err := up.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn := transport.NewWSConn(ws)
	yamuxSess, err := transport.ServerSession(conn)
	if err != nil {
		_ = conn.Close()
		return
	}
	tok, err := s.st.TokenByID(c.TokenID)
	if err != nil {
		_ = yamuxSess.Close()
		return
	}
	as := &AgentSession{
		ClientID:        c.ClientID,
		UserID:          c.UserID,
		TokenID:         c.TokenID,
		TokenHash:       tok.SecretHash,
		SessionID:       randomID(),
		Session:         yamuxSess,
		RemoteIP:        remoteIP(r),
		Services:        make(map[uint32]*store.Service),
		Routes:          make(map[uint32]*store.Route),
		PublicListeners: make(map[int]net.Listener),
		p2pAckWaiters:   make(map[string]chan protocol.Message),
	}
	s.mu.Lock()
	if old, ok := s.agents[c.ClientID]; ok {
		_ = old.Session.Close()
	}
	s.agents[c.ClientID] = as
	s.mu.Unlock()
	_ = s.st.SetClientStatus(int64(c.ClientID), true)
	s.logger.Info("agent connected", "client_id", c.ClientID, "session", as.SessionID, "remote_ip", as.RemoteIP)
	defer s.removeAgent(as)

	ctrl, err := yamuxSess.AcceptStream()
	if err != nil {
		return
	}
	cc := &controlConn{Conn: ctrl}
	as.setControl(cc)
	defer func() {
		as.setControl(nil)
		_ = cc.Close()
	}()
	hb := s.cfg.HeartbeatInterval
	_ = cc.writeMessage(protocol.Message{
		Type: "HELLO_ACK", ClientID: c.ClientID, ServerVersion: "0.2.0",
		HeartbeatIntervalMs: hb.Milliseconds(), PublicHost: s.cfg.PublicHost,
	})
	// Detect a dead/half-open agent link at the application layer (independent
	// of yamux's longer keepalive timeout) so visitor sessions are torn down
	// promptly instead of showing a phantom "connected" target.
	deadline := 3 * hb
	_ = ctrl.SetReadDeadline(time.Now().Add(deadline))
	go func() {
		ticker := time.NewTicker(hb)
		defer ticker.Stop()
		for {
			select {
			case <-yamuxSess.CloseChan():
				return
			case <-ticker.C:
				if err := cc.writeMessage(protocol.Message{Type: "PING", TimestampMs: time.Now().UnixMilli()}); err != nil {
					_ = yamuxSess.Close()
					return
				}
			}
		}
	}()
	for {
		msg, err := protocol.ReadMessage(ctrl)
		if err != nil {
			return
		}
		_ = ctrl.SetReadDeadline(time.Now().Add(deadline))
		switch msg.Type {
		case "PING":
			_ = cc.writeMessage(protocol.Message{Type: "PONG", TimestampMs: msg.TimestampMs})
		case "PONG":
		case "SERVICE_REGISTER", "SERVICE_UPDATE":
			s.handleServiceRegister(as, cc, msg)
		case "ROUTE_REGISTER":
			s.handleRouteRegister(as, cc, msg)
		case "STREAM_REPORT":
			s.logger.Debug("stream report", "request_id", msg.RequestID, "in", msg.BytesIn, "out", msg.BytesOut)
		case "P2P_REGISTER":
			s.handleP2PRegister(as, msg)
		case "P2P_PREPARE_ACK":
			as.deliverP2PAck(msg)
		default:
			_ = cc.writeMessage(protocol.Message{Type: "ERROR", Code: protocol.ErrInternal, Message: "unknown control message: " + msg.Type})
		}
	}
}

func (s *Server) removeAgent(as *AgentSession) {
	s.mu.Lock()
	// A newer session may already have replaced this one during a fast
	// reconnect. In that case this is a stale teardown and must not mark the
	// client offline or kill its visitor sessions.
	if cur, ok := s.agents[as.ClientID]; !ok || cur != as {
		s.mu.Unlock()
		return
	}
	delete(s.agents, as.ClientID)
	var visitors []*VisitorSession
	for id, v := range s.visitors {
		if v.ClientID == as.ClientID {
			visitors = append(visitors, v)
			delete(s.visitors, id)
		}
	}
	s.mu.Unlock()
	for port, ln := range as.PublicListeners {
		_ = ln.Close()
		s.allocator.Release(port)
	}
	_ = as.Session.Close()
	_ = s.st.SetClientStatus(int64(as.ClientID), false)
	s.logger.Info("agent disconnected", "client_id", as.ClientID, "session", as.SessionID)
	// Close visitor sessions bound to this client; their WSS handlers log
	// the disconnect when the sessions unwind.
	for _, v := range visitors {
		_ = v.Session.Close()
	}
}

// RebindListeners re-acquires public port listeners after a SERVICE_REGISTER update.
func (s *Server) handleServiceRegister(as *AgentSession, ctrl *controlConn, msg protocol.Message) {
	var rows []store.Service
	results := make([]protocol.Result, 0, len(msg.Services))
	for _, sv := range msg.Services {
		if !sv.Enabled {
			continue
		}
		if !validProtocol(sv.Protocol) || sv.LocalPort < 1 || sv.LocalPort > 65535 {
			results = append(results, protocol.Result{Name: sv.Name, Error: "invalid service definition"})
			continue
		}
		row := store.Service{
			Name: sv.Name, Protocol: sv.Protocol, LocalIP: sv.LocalIP, LocalPort: sv.LocalPort,
			Enabled: true, AllowedCIDRs: strings.Join(sv.AllowedCIDRs, ","),
		}
		if sv.DesiredPublicPort > 0 {
			row.PublicPort = nullInt64(int64(sv.DesiredPublicPort))
		}
		rows = append(rows, row)
	}
	saved, err := s.st.ReplaceServices(int64(as.ClientID), rows)
	if err != nil {
		_ = ctrl.writeMessage(protocol.Message{Type: "ERROR", Code: protocol.ErrInternal, Message: err.Error()})
		return
	}
	// Release this agent's old listeners before re-binding.
	for port, ln := range as.PublicListeners {
		_ = ln.Close()
		s.allocator.Release(port)
	}
	as.PublicListeners = make(map[int]net.Listener)
	as.Services = make(map[uint32]*store.Service)

	for i := range saved {
		ln, port, err := s.allocator.Acquire(int(saved[i].PublicPort.Int64))
		if err != nil {
			results = append(results, protocol.Result{Name: saved[i].Name, Error: err.Error()})
			continue
		}
		saved[i].PublicPort = nullInt64(int64(port))
		_, _ = s.st.DB().Exec(`UPDATE services SET public_port=? WHERE id=?`, port, saved[i].ID)
		as.PublicListeners[port] = ln
		as.Services[saved[i].ID] = &saved[i]
		results = append(results, protocol.Result{Name: saved[i].Name, ServiceID: saved[i].ID, PublicPort: port})
		go s.servePublicPort(as, ln, &saved[i])
	}
	_ = ctrl.writeMessage(protocol.Message{Type: "SERVICE_REGISTER_ACK", Results: results})
}

func (s *Server) handleRouteRegister(as *AgentSession, ctrl *controlConn, msg protocol.Message) {
	var rows []store.Route
	results := make([]protocol.Result, 0, len(msg.Routes))
	for _, r := range msg.Routes {
		if !r.Enabled {
			continue
		}
		prefix, err := netip.ParsePrefix(r.CIDR)
		if err != nil || prefix.Bits() < 8 {
			results = append(results, protocol.Result{Name: r.Name, Error: "invalid CIDR or prefix <8 (0.0.0.0/0 forbidden)"})
			continue
		}
		if r.PortPolicy != "all" && r.PortPolicy != "allow" && r.PortPolicy != "deny" {
			results = append(results, protocol.Result{Name: r.Name, Error: "invalid port_policy"})
			continue
		}
		if _, err := auth.ParsePorts(r.Ports); err != nil {
			results = append(results, protocol.Result{Name: r.Name, Error: err.Error()})
			continue
		}
		rows = append(rows, store.Route{
			Name: r.Name, CIDR: prefix.Masked().String(), PortPolicy: r.PortPolicy,
			Ports: nullString(r.Ports), Enabled: true,
		})
	}
	if len(rows) > 32 {
		_ = ctrl.writeMessage(protocol.Message{Type: "ERROR", Code: protocol.ErrRouteNotAllowed, Message: "too many routes (max 32)"})
		return
	}
	saved, err := s.st.ReplaceRoutes(int64(as.ClientID), rows)
	if err != nil {
		_ = ctrl.writeMessage(protocol.Message{Type: "ERROR", Code: protocol.ErrInternal, Message: err.Error()})
		return
	}
	as.Routes = make(map[uint32]*store.Route, len(saved))
	for i := range saved {
		as.Routes[saved[i].ID] = &saved[i]
		results = append(results, protocol.Result{Name: saved[i].Name, RouteID: saved[i].ID})
	}
	s.mu.Lock()
	s.routeVersion++
	version := s.routeVersion
	s.mu.Unlock()
	_ = ctrl.writeMessage(protocol.Message{Type: "ROUTE_REGISTER_ACK", Results: results, Version: version})
	s.pushRoutesToVisitors(as.ClientID)
}

func (s *Server) pushRoutesToVisitors(clientID uint32) {
	s.mu.RLock()
	var targets []*VisitorSession
	for _, v := range s.visitors {
		if v.ClientID == clientID {
			targets = append(targets, v)
		}
	}
	version := s.routeVersion
	s.mu.RUnlock()
	for _, v := range targets {
		if v.controlConn() != nil {
			_ = v.sendControl(protocol.Message{
				Type: "ROUTE_PUSH", Version: version, Routes: s.effectiveRoutes(v),
			})
		}
	}
}

func (s *Server) effectiveRoutes(v *VisitorSession) []protocol.Route {
	rows, err := s.st.ListRoutesByClient(int64(v.ClientID))
	if err != nil {
		return nil
	}
	// When no explicit token_route_acl rules exist, the token inherits every
	// route declared by its bound controlled end (with the route's own port
	// policy). Explicit rules narrow the grant to the listed routes.
	rules, err := s.st.TokenRouteRules(v.TokenID)
	if err != nil {
		return nil
	}
	aclByRoute := make(map[uint32]store.TokenRouteACL, len(rules))
	for _, r := range rules {
		aclByRoute[r.ClientRouteID] = r
	}
	hasACL := len(rules) > 0
	var out []protocol.Route
	for _, r := range rows {
		if !r.Enabled {
			continue
		}
		policy, ports := r.PortPolicy, r.Ports.String
		if hasACL {
			acl, ok := aclByRoute[r.ID]
			if !ok {
				continue // token not granted for this route
			}
			policy, ports = acl.PortPolicy, acl.Ports.String
		}
		out = append(out, protocol.Route{
			RouteID: r.ID, Name: r.Name, CIDR: r.CIDR, PortPolicy: policy, Ports: ports, Enabled: true,
		})
	}
	return out
}

// ---- Public port listener (mode A) ----

func (s *Server) servePublicPort(as *AgentSession, ln net.Listener, svc *store.Service) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go s.handlePublicConn(as, svc, conn)
	}
}

func (s *Server) handlePublicConn(as *AgentSession, svc *store.Service, conn net.Conn) {
	defer conn.Close()
	src, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return
	}
	dst := netip.MustParseAddrPort(fmt.Sprintf("%s:%d", svc.LocalIP, svc.LocalPort))
	h := protocol.StreamHeader{
		RequestID: protocol.NewRequestID(),
		ClientID:  as.ClientID,
		ServiceID: svc.ID,
		Protocol:  protocolForService(svc.Protocol),
	}
	h.SetSource(src)
	h.SetDest(dst)
	decision := s.acl.Authorize(acl.Request{
		UserID:        as.UserID,
		TokenHash:     as.TokenHash,
		ClientID:      as.ClientID,
		ServiceID:     svc.ID,
		Protocol:      h.Protocol,
		SrcIP:         src.Addr(),
		DstIP:         dst.Addr(),
		DstPort:       dst.Port(),
		ActiveStreams: int(as.ActiveStreams.Load()),
		MaxStreams:    s.cfg.MaxStreamsPerClient,
	})
	if !decision.Allow {
		s.audit(store.AuditEntry{
			UserID: nullInt64(as.UserID), ClientID: nullInt64(int64(as.ClientID)),
			ServiceID: nullInt64(int64(svc.ID)), AccessMode: nullString("public_port"),
			RequestID: nullString(strconv.FormatUint(h.RequestID, 10)), Action: "stream_open",
			SrcIP: nullString(src.Addr().String()), DstIP: nullString(dst.Addr().String()),
			DstPort: nullInt64(int64(dst.Port())), Protocol: nullString(svc.Protocol),
			Result: "deny", Reason: nullString(decision.Reason),
		})
		return
	}
	as.ActiveStreams.Add(1)
	defer as.ActiveStreams.Add(-1)
	_ = s.relayToAgent(as, &h, conn, as.UserID, "public_port", decision, nil)
}

func (s *Server) isCurrentAgent(as *AgentSession) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cur, ok := s.agents[as.ClientID]
	return ok && cur == as
}

// relayToAgent opens a yamux stream on the target Agent, sends StreamHeader,
// checks ACK and relays. It returns the setup/ACK error code (0 on success) so
// callers can report the failure to the visitor instead of acknowledging a
// stream whose agent side is already dead.
func (s *Server) relayToAgent(as *AgentSession, h *protocol.StreamHeader, clientConn net.Conn,
	userID int64, accessMode string, decision acl.Decision, onReady func()) uint32 {
	stream, err := as.Session.OpenStream()
	if err != nil {
		s.logger.Warn("open agent stream failed", "client", as.ClientID, "err", err)
		// The agent's yamux session is dead; retire it immediately so the
		// client status and bound visitor sessions do not stay stale.
		if s.isCurrentAgent(as) {
			s.removeAgent(as)
		}
		return protocol.ErrClientOffline
	}
	defer stream.Close()
	if err := h.WriteHeader(stream); err != nil {
		s.logger.Warn("write agent stream header failed", "client", as.ClientID, "err", err)
		return protocol.ErrClientOffline
	}
	// Bound the wait for the agent's ACK: a half-open agent link would
	// otherwise leave this handler (and the visitor stream) hanging until the
	// control heartbeat eventually times out.
	_ = stream.SetReadDeadline(time.Now().Add(20 * time.Second))
	code, err := protocol.ReadAck(stream)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		s.logger.Warn("agent stream ack failed", "client", as.ClientID, "err", err)
		if s.isCurrentAgent(as) {
			s.removeAgent(as)
		}
		return protocol.ErrClientOffline
	}
	if code != 0 {
		s.audit(store.AuditEntry{
			UserID: nullInt64(userID), ClientID: nullInt64(int64(as.ClientID)),
			ServiceID: nullInt64(int64(h.ServiceID)), AccessMode: nullString(accessMode),
			RequestID: nullString(strconv.FormatUint(h.RequestID, 10)), Action: "stream_open",
			SrcIP: nullString(h.SourceAddr().String()), DstIP: nullString(h.DestAddr().String()),
			DstPort: nullInt64(int64(h.DstPort)), Result: "deny",
			Reason: nullString(fmt.Sprintf("agent rejected: %s", protocol.ErrorMessage(code))),
		})
		return code
	}
	// Notify the caller (visitor) only after the agent has accepted the stream,
	// and before starting the bidirectional relay which waits for visitor data.
	if onReady != nil {
		onReady()
	}
	var in, out int64
	if accessMode == "file_transfer" {
		in, out = forward.RelayFileTransfer(clientConn, stream, forward.IdleTimeout("raw_tcp", h.DstPort))
	} else {
		in, out = forward.Relay(clientConn, stream, forward.IdleTimeout("raw_tcp", h.DstPort))
	}
	s.audit(store.AuditEntry{
		UserID: nullInt64(userID), ClientID: nullInt64(int64(as.ClientID)),
		ServiceID: nullInt64(int64(h.ServiceID)), AccessMode: nullString(accessMode),
		RequestID: nullString(strconv.FormatUint(h.RequestID, 10)), Action: "stream_close",
		SrcIP: nullString(h.SourceAddr().String()), DstIP: nullString(h.DestAddr().String()),
		DstPort: nullInt64(int64(h.DstPort)), Result: "allow",
		BytesIn: in, BytesOut: out,
	})
	return 0
}

// ---- Visitor WSS gateway (Q1=A + R13 host proxy) ----

func (s *Server) handleVisitorWSS(w http.ResponseWriter, r *http.Request) {
	c, err := s.authenticate(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	_, agentOnline := s.agents[c.ClientID]
	s.mu.RUnlock()
	if !agentOnline {
		http.Error(w, protocol.ErrorMessage(protocol.ErrClientOffline), http.StatusServiceUnavailable)
		return
	}
	up := transport.Upgrader()
	ws, err := up.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn := transport.NewWSConn(ws)
	yamuxSess, err := transport.ServerSession(conn)
	if err != nil {
		_ = conn.Close()
		return
	}
	tok, err := s.st.TokenByID(c.TokenID)
	if err != nil {
		_ = yamuxSess.Close()
		return
	}
	vs := &VisitorSession{
		ID: randomID(), UserID: c.UserID, TokenID: c.TokenID, TokenHash: tok.SecretHash,
		ClientID: c.ClientID, RemoteIP: remoteIP(r), AccessMode: "host_proxy",
		StartedAt: time.Now().UTC(), Session: yamuxSess,
	}
	s.mu.Lock()
	s.visitors[vs.ID] = vs
	s.mu.Unlock()
	s.logger.Info("visitor connected", "session", vs.ID, "client_id", vs.ClientID,
		"user_id", vs.UserID, "remote_ip", vs.RemoteIP)
	defer func() {
		s.mu.Lock()
		delete(s.visitors, vs.ID)
		s.mu.Unlock()
		_ = yamuxSess.Close()
		s.logger.Info("visitor disconnected", "session", vs.ID, "client_id", vs.ClientID)
	}()

	ctrl, err := yamuxSess.AcceptStream()
	if err != nil {
		return
	}
	vs.setControl(ctrl)
	defer func() {
		vs.setControl(nil)
		_ = ctrl.Close()
	}()
	hello, err := protocol.ReadMessage(ctrl)
	if err != nil || hello.Type != "VISITOR_HELLO" {
		return
	}
	if hello.TokenHash != "" && hello.TokenHash != vs.TokenHash {
		_ = vs.sendControl(protocol.Message{Type: "ERROR", Code: protocol.ErrTokenInvalid, Message: "token mismatch"})
		return
	}
	s.mu.RLock()
	version := s.routeVersion
	s.mu.RUnlock()
	hb := s.cfg.HeartbeatInterval
	if err := vs.sendControl(protocol.Message{
		Type: "VISITOR_HELLO_ACK", ClientID: c.ClientID, RouteVersion: version,
		Routes: s.effectiveRoutes(vs), HeartbeatIntervalMs: hb.Milliseconds(),
	}); err != nil {
		return
	}
	// The visitor's control stream carries length-prefixed JSON PING/PONG and
	// ROUTE_PUSH messages. It must be serviced on its own loop; otherwise the
	// visitor never gets a PONG, its control read deadline expires, and the
	// tunnel drops (typically within 30-45s on an unstable link).
	go func() {
		s.visitorControlLoop(vs, ctrl, hb)
		_ = yamuxSess.Close()
	}()

	for {
		stream, err := yamuxSess.AcceptStream()
		if err != nil {
			return
		}
		go s.handleVisitorStream(vs, stream)
	}
}

func controlReadDeadline(hb time.Duration) time.Duration {
	deadline := 3 * hb
	if deadline < 3*time.Second {
		deadline = 3 * time.Second
	}
	return deadline
}

func (s *Server) visitorControlLoop(vs *VisitorSession, ctrl net.Conn, hb time.Duration) {
	deadline := controlReadDeadline(hb)
	_ = ctrl.SetReadDeadline(time.Now().Add(deadline))
	for {
		msg, err := protocol.ReadMessage(ctrl)
		if err != nil {
			s.logger.Debug("visitor control loop closed", "session", vs.ID, "err", err)
			return
		}
		_ = ctrl.SetReadDeadline(time.Now().Add(deadline))
		switch msg.Type {
		case "PING":
			if err := vs.sendControl(protocol.Message{Type: "PONG", TimestampMs: msg.TimestampMs}); err != nil {
				return
			}
		case "PONG":
		case "ERROR":
			s.logger.Warn("visitor control error", "code", msg.Code, "message", msg.Message)
		case "P2P_REQUEST":
			go s.handleP2PRequest(vs, msg)
		case "P2P_RESULT":
			s.handleP2PResult(vs, msg)
		}
	}
}

func (s *Server) handleVisitorStream(vs *VisitorSession, stream net.Conn) {
	defer stream.Close()
	h, err := protocol.ReadHeader(stream)
	if err != nil {
		return
	}
	visitorSrc, _ := netip.ParseAddrPort(vs.RemoteIP + ":0")
	fileTransfer := h.IsFileTransfer()
	if fileTransfer && (h.Protocol != protocol.ProtoFileTransfer || h.IsRouteMode() || h.IsP2P()) {
		_ = protocol.WriteAck(stream, protocol.ErrProtoMismatch)
		return
	}
	if !fileTransfer && h.Protocol == protocol.ProtoFileTransfer {
		_ = protocol.WriteAck(stream, protocol.ErrProtoMismatch)
		return
	}
	accessMode := "host_proxy"
	if fileTransfer {
		accessMode = "file_transfer"
	}
	decision := s.acl.Authorize(acl.Request{
		UserID:        vs.UserID,
		TokenHash:     vs.TokenHash,
		ClientID:      vs.ClientID,
		ServiceID:     h.ServiceID,
		RouteMode:     h.IsRouteMode(),
		FileTransfer:  fileTransfer,
		Protocol:      h.Protocol,
		SrcIP:         visitorSrc.Addr(),
		DstIP:         h.DestAddr(),
		DstPort:       h.DstPort,
		ActiveStreams: int(vs.ActiveStreams.Load()),
		MaxStreams:    s.cfg.MaxStreamsPerClient,
	})
	if !decision.Allow {
		_ = protocol.WriteAck(stream, decision.Code)
		var auditProtocol sql.NullString
		if fileTransfer {
			auditProtocol = nullString("file_transfer")
		}
		s.audit(store.AuditEntry{
			UserID: nullInt64(vs.UserID), ClientID: nullInt64(int64(vs.ClientID)),
			VisitorSessionID: nullString(vs.ID), RouteID: nullInt64(int64(h.ServiceID)),
			AccessMode: nullString(accessMode), RequestID: nullString(strconv.FormatUint(h.RequestID, 10)),
			Action: "stream_open", SrcIP: nullString(h.SourceAddr().String()),
			DstIP: nullString(h.DestAddr().String()), DstPort: nullInt64(int64(h.DstPort)),
			Protocol: auditProtocol,
			Result:   "deny", Reason: nullString(decision.Reason),
		})
		return
	}
	s.mu.RLock()
	as, ok := s.agents[vs.ClientID]
	s.mu.RUnlock()
	if !ok {
		_ = protocol.WriteAck(stream, protocol.ErrClientOffline)
		return
	}
	vs.ActiveStreams.Add(1)
	defer vs.ActiveStreams.Add(-1)
	// Replace SrcIP/SrcPort with the visitor's real public IP:port for ACL & audit.
	forwardH := *h
	forwardH.SetSource(visitorSrc)
	code := s.relayToAgent(as, &forwardH, stream, vs.UserID, accessMode, decision, func() {
		_ = protocol.WriteAck(stream, 0)
	})
	if code != 0 {
		_ = protocol.WriteAck(stream, code)
	}
}

func protocolForService(name string) protocol.Protocol {
	switch name {
	case "http":
		return protocol.ProtoHTTP
	case "ssh":
		return protocol.ProtoSSH
	case "vnc":
		return protocol.ProtoVNC
	default:
		return protocol.ProtoRawTCP
	}
}

func validProtocol(name string) bool {
	switch name {
	case "http", "ssh", "vnc", "raw_tcp":
		return true
	default:
		return false
	}
}

func randomID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
