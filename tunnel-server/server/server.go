// Package server implements the tunnel gateway, session registry and admin REST API.
package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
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
	control       net.Conn
	ActiveStreams atomic.Int64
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
		cfg:       cfg,
		st:        st,
		acl:       acl.New(st),
		allocator: NewPortAllocator(cfg.PortStart, cfg.PortEnd),
		pepper:    pepper,
		jwtSecret: secret,
		logger:    slog.Default(),
		agents:    make(map[uint32]*AgentSession),
		visitors:  make(map[string]*VisitorSession),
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
		Username   string `json:"username"`
		Password   string `json:"password"`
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
	u, err := s.st.UserByUsername(req.Username)
	if err != nil || u.Status != "active" || !auth.VerifyPassword(u.PasswordHash, req.Password) {
		writeJSON(w, protocol.ErrAuthFailed, protocol.ErrorMessage(protocol.ErrAuthFailed), nil)
		return
	}
	token := strings.TrimSpace(req.Token)
	if token == "" {
		writeJSON(w, protocol.ErrTokenInvalid, "请先在 Agent 端设置配对 token", nil)
		return
	}
	hash := auth.HashToken(s.pepper, token)
	if req.ClientName == "" {
		req.ClientName = "agent-" + strconv.FormatInt(u.ID, 10)
	}
	// First-come-first-served: reject a token already owned by another client
	// before creating any client row, so a rejected agent leaves no phantom row.
	var boundClientID, existingClientID int64
	_ = s.st.DB().QueryRow(`SELECT client_id FROM tokens WHERE secret_hash=?`, hash).Scan(&boundClientID)
	_ = s.st.DB().QueryRow(`SELECT id FROM clients WHERE name=? AND user_id=?`, req.ClientName, u.ID).Scan(&existingClientID)
	if boundClientID != 0 && (existingClientID == 0 || boundClientID != existingClientID) {
		writeJSON(w, protocol.ErrTokenInvalid, "token 已被其他被控端占用，请更换 token", nil)
		return
	}
	c := &store.Client{
		UserID: u.ID, Name: req.ClientName, OS: req.OS, Arch: req.Arch,
		Version: req.Version, LastIP: remoteIP(r),
	}
	if err := s.st.UpsertClient(c); err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	// The Agent reports its own pairing token; the server registers it and
	// binds it to this client (no admin pre-issuance required).
	tok, err := s.st.RegisterAgentToken(hash, uint32(c.ID), u.ID)
	if err != nil {
		writeJSON(w, protocol.ErrTokenInvalid, "token 登记失败: "+err.Error(), nil)
		return
	}
	_, _ = s.st.DB().Exec(`UPDATE clients SET token_id=? WHERE id=?`, tok.ID, c.ID)
	jwt, err := auth.SignJWT(s.jwtSecret, auth.Claims{
		UserID: u.ID, ClientID: uint32(c.ID), TokenID: tok.ID, Role: u.Role, Subject: u.Username,
	}, 24*time.Hour)
	if err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	s.audit(store.AuditEntry{UserID: nullInt64(u.ID), ClientID: nullInt64(c.ID), Action: "login", Result: "allow"})
	writeJSON(w, 0, "ok", map[string]any{"client_id": c.ID, "token_id": tok.ID, "access_token": jwt, "expires_in": 86400})
}

func (s *Server) apiVisitorLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Token    string `json:"token"`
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
	token := strings.TrimSpace(req.Token)
	if token == "" {
		writeJSON(w, protocol.ErrTokenInvalid, "请输入被控端配对 token", nil)
		return
	}
	hash := auth.HashToken(s.pepper, token)
	// Any authenticated user who knows the Agent-reported token may pair to it.
	tok, err := s.st.ValidTokenForVisitor(hash, u.ID)
	if err != nil {
		writeJSON(w, protocol.ErrTokenInvalid, protocol.ErrorMessage(protocol.ErrTokenInvalid), nil)
		return
	}
	clientID := uint32(tok.ClientID.Int64)
	s.mu.RLock()
	_, online := s.agents[clientID]
	s.mu.RUnlock()
	if !online {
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
	writeJSON(w, 0, "ok", map[string]any{"client_id": clientID, "token_id": tok.ID, "access_token": jwt, "expires_in": 43200})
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
	}
	s.mu.Lock()
	if old, ok := s.agents[c.ClientID]; ok {
		_ = old.Session.Close()
	}
	s.agents[c.ClientID] = as
	s.mu.Unlock()
	_ = s.st.SetClientStatus(int64(c.ClientID), true)
	defer s.removeAgent(as)

	ctrl, err := yamuxSess.AcceptStream()
	if err != nil {
		return
	}
	defer ctrl.Close()
	_ = protocol.WriteMessage(ctrl, protocol.Message{
		Type: "HELLO_ACK", ClientID: c.ClientID, ServerVersion: "0.2.0",
		HeartbeatIntervalMs: s.cfg.HeartbeatInterval.Milliseconds(), PublicHost: s.cfg.PublicHost,
	})
	for {
		msg, err := protocol.ReadMessage(ctrl)
		if err != nil {
			return
		}
		switch msg.Type {
		case "PING":
			_ = protocol.WriteMessage(ctrl, protocol.Message{Type: "PONG", TimestampMs: msg.TimestampMs})
		case "SERVICE_REGISTER", "SERVICE_UPDATE":
			s.handleServiceRegister(as, ctrl, msg)
		case "ROUTE_REGISTER":
			s.handleRouteRegister(as, ctrl, msg)
		case "STREAM_REPORT":
			s.logger.Debug("stream report", "request_id", msg.RequestID, "in", msg.BytesIn, "out", msg.BytesOut)
		default:
			_ = protocol.WriteMessage(ctrl, protocol.Message{Type: "ERROR", Code: protocol.ErrInternal, Message: "unknown control message: " + msg.Type})
		}
	}
}

func (s *Server) removeAgent(as *AgentSession) {
	s.mu.Lock()
	if cur, ok := s.agents[as.ClientID]; ok && cur == as {
		delete(s.agents, as.ClientID)
	}
	s.mu.Unlock()
	for port, ln := range as.PublicListeners {
		_ = ln.Close()
		s.allocator.Release(port)
	}
	_ = as.Session.Close()
	_ = s.st.SetClientStatus(int64(as.ClientID), false)
	// Close visitor sessions bound to this client.
	s.mu.Lock()
	for id, v := range s.visitors {
		if v.ClientID == as.ClientID {
			_ = v.Session.Close()
			delete(s.visitors, id)
		}
	}
	s.mu.Unlock()
}

// RebindListeners re-acquires public port listeners after a SERVICE_REGISTER update.
func (s *Server) handleServiceRegister(as *AgentSession, ctrl net.Conn, msg protocol.Message) {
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
		_ = protocol.WriteMessage(ctrl, protocol.Message{Type: "ERROR", Code: protocol.ErrInternal, Message: err.Error()})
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
	_ = protocol.WriteMessage(ctrl, protocol.Message{Type: "SERVICE_REGISTER_ACK", Results: results})
}

func (s *Server) handleRouteRegister(as *AgentSession, ctrl net.Conn, msg protocol.Message) {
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
		_ = protocol.WriteMessage(ctrl, protocol.Message{Type: "ERROR", Code: protocol.ErrRouteNotAllowed, Message: "too many routes (max 32)"})
		return
	}
	saved, err := s.st.ReplaceRoutes(int64(as.ClientID), rows)
	if err != nil {
		_ = protocol.WriteMessage(ctrl, protocol.Message{Type: "ERROR", Code: protocol.ErrInternal, Message: err.Error()})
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
	_ = protocol.WriteMessage(ctrl, protocol.Message{Type: "ROUTE_REGISTER_ACK", Results: results, Version: version})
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
		// Control stream is stored on VisitorSession below via controlStream field.
		if v.control != nil {
			_ = protocol.WriteMessage(v.control, protocol.Message{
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
	s.relayToAgent(as, &h, conn, as.UserID, "public_port", decision)
}

// relayToAgent opens a yamux stream on the target Agent, sends StreamHeader, checks ACK and relays.
func (s *Server) relayToAgent(as *AgentSession, h *protocol.StreamHeader, clientConn net.Conn,
	userID int64, accessMode string, decision acl.Decision) {
	stream, err := as.Session.OpenStream()
	if err != nil {
		s.logger.Warn("open agent stream failed", "client", as.ClientID, "err", err)
		return
	}
	defer stream.Close()
	if err := h.WriteHeader(stream); err != nil {
		return
	}
	code, err := protocol.ReadAck(stream)
	if err != nil || code != 0 {
		if code == 0 && err != nil {
			s.logger.Warn("agent stream ack failed", "err", err)
		}
		s.audit(store.AuditEntry{
			UserID: nullInt64(userID), ClientID: nullInt64(int64(as.ClientID)),
			ServiceID: nullInt64(int64(h.ServiceID)), AccessMode: nullString(accessMode),
			RequestID: nullString(strconv.FormatUint(h.RequestID, 10)), Action: "stream_open",
			SrcIP: nullString(h.SourceAddr().String()), DstIP: nullString(h.DestAddr().String()),
			DstPort: nullInt64(int64(h.DstPort)), Result: "deny",
			Reason: nullString(fmt.Sprintf("agent rejected: %s", protocol.ErrorMessage(code))),
		})
		return
	}
	in, out := forward.Relay(clientConn, stream, forward.IdleTimeout("raw_tcp", h.DstPort))
	s.audit(store.AuditEntry{
		UserID: nullInt64(userID), ClientID: nullInt64(int64(as.ClientID)),
		ServiceID: nullInt64(int64(h.ServiceID)), AccessMode: nullString(accessMode),
		RequestID: nullString(strconv.FormatUint(h.RequestID, 10)), Action: "stream_close",
		SrcIP: nullString(h.SourceAddr().String()), DstIP: nullString(h.DestAddr().String()),
		DstPort: nullInt64(int64(h.DstPort)), Result: "allow",
		BytesIn: in, BytesOut: out,
	})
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
	defer func() {
		s.mu.Lock()
		delete(s.visitors, vs.ID)
		s.mu.Unlock()
		_ = yamuxSess.Close()
	}()

	ctrl, err := yamuxSess.AcceptStream()
	if err != nil {
		return
	}
	vs.control = ctrl
	defer ctrl.Close()
	hello, err := protocol.ReadMessage(ctrl)
	if err != nil || hello.Type != "VISITOR_HELLO" {
		return
	}
	if hello.TokenHash != "" && hello.TokenHash != vs.TokenHash {
		_ = protocol.WriteMessage(ctrl, protocol.Message{Type: "ERROR", Code: protocol.ErrTokenInvalid, Message: "token mismatch"})
		return
	}
	s.mu.RLock()
	version := s.routeVersion
	s.mu.RUnlock()
	_ = protocol.WriteMessage(ctrl, protocol.Message{
		Type: "VISITOR_HELLO_ACK", ClientID: c.ClientID, RouteVersion: version,
		Routes: s.effectiveRoutes(vs), HeartbeatIntervalMs: s.cfg.HeartbeatInterval.Milliseconds(),
	})

	for {
		stream, err := yamuxSess.AcceptStream()
		if err != nil {
			return
		}
		go s.handleVisitorStream(vs, stream)
	}
}

func (s *Server) handleVisitorStream(vs *VisitorSession, stream net.Conn) {
	defer stream.Close()
	h, err := protocol.ReadHeader(stream)
	if err != nil {
		return
	}
	visitorSrc, _ := netip.ParseAddrPort(vs.RemoteIP + ":0")
	decision := s.acl.Authorize(acl.Request{
		UserID:        vs.UserID,
		TokenHash:     vs.TokenHash,
		ClientID:      vs.ClientID,
		ServiceID:     h.ServiceID,
		RouteMode:     h.IsRouteMode(),
		Protocol:      h.Protocol,
		SrcIP:         visitorSrc.Addr(),
		DstIP:         h.DestAddr(),
		DstPort:       h.DstPort,
		ActiveStreams: int(vs.ActiveStreams.Load()),
		MaxStreams:    s.cfg.MaxStreamsPerClient,
	})
	if !decision.Allow {
		_ = protocol.WriteAck(stream, decision.Code)
		s.audit(store.AuditEntry{
			UserID: nullInt64(vs.UserID), ClientID: nullInt64(int64(vs.ClientID)),
			VisitorSessionID: nullString(vs.ID), RouteID: nullInt64(int64(h.ServiceID)),
			AccessMode: nullString("host_proxy"), RequestID: nullString(strconv.FormatUint(h.RequestID, 10)),
			Action: "stream_open", SrcIP: nullString(h.SourceAddr().String()),
			DstIP: nullString(h.DestAddr().String()), DstPort: nullInt64(int64(h.DstPort)),
			Result: "deny", Reason: nullString(decision.Reason),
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
	_ = protocol.WriteAck(stream, 0)
	vs.ActiveStreams.Add(1)
	defer vs.ActiveStreams.Add(-1)
	// Replace SrcIP/SrcPort with the visitor's real public IP:port for ACL & audit.
	forwardH := *h
	forwardH.SetSource(visitorSrc)
	s.relayToAgent(as, &forwardH, stream, vs.UserID, "host_proxy", decision)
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
