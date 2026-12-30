package server

import (
	"database/sql"
	"net/http"
	"strconv"
	"strings"
	"time"

	"tunnel-server/auth"
	"tunnel-server/protocol"
	"tunnel-server/store"
)

func pathID(r *http.Request) (int64, error) {
	return strconv.ParseInt(r.PathValue("id"), 10, 64)
}

func (s *Server) apiGetSettings(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.DB().Query(`SELECT key,value FROM settings`)
	if err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err == nil {
			if k == "jwt_secret" || k == "token_pepper" {
				continue
			}
			out[k] = v
		}
	}
	writeJSON(w, 0, "ok", out)
}

func (s *Server) apiPutSettings(w http.ResponseWriter, r *http.Request) {
	var kv map[string]string
	if err := decodeJSON(r, &kv); err != nil {
		writeJSON(w, protocol.ErrAuthFailed, err.Error(), nil)
		return
	}
	for k, v := range kv {
		if k == "jwt_secret" || k == "token_pepper" {
			continue
		}
		if err := s.st.SetSetting(k, v); err != nil {
			writeJSON(w, protocol.ErrInternal, err.Error(), nil)
			return
		}
	}
	writeJSON(w, 0, "ok", nil)
}

func (s *Server) apiListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.st.ListUsers()
	if err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	for i := range users {
		users[i].PasswordHash = ""
	}
	writeJSON(w, 0, "ok", users)
}

func (s *Server) apiCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Username == "" || len(req.Password) < 8 {
		writeJSON(w, protocol.ErrAuthFailed, "username required and password >= 8 chars", nil)
		return
	}
	if req.Role != "admin" && req.Role != "operator" && req.Role != "user" {
		req.Role = "user"
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	u := &store.User{Username: req.Username, PasswordHash: hash, Role: req.Role}
	if err := s.st.CreateUser(u); err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	u.PasswordHash = ""
	writeJSON(w, 0, "ok", u)
}

func (s *Server) apiUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeJSON(w, protocol.ErrAuthFailed, "invalid id", nil)
		return
	}
	var req struct {
		Role     string `json:"role"`
		Status   string `json:"status"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, protocol.ErrAuthFailed, err.Error(), nil)
		return
	}
	if req.Password != "" {
		if len(req.Password) < 8 {
			writeJSON(w, protocol.ErrAuthFailed, "password too short", nil)
			return
		}
		hash, err := auth.HashPassword(req.Password)
		if err != nil {
			writeJSON(w, protocol.ErrInternal, err.Error(), nil)
			return
		}
		if _, err := s.st.DB().Exec(`UPDATE users SET password_hash=? WHERE id=?`, hash, id); err != nil {
			writeJSON(w, protocol.ErrInternal, err.Error(), nil)
			return
		}
	}
	if req.Role != "" || req.Status != "" {
		u, err := s.st.UserByID(id)
		if err != nil {
			writeJSON(w, protocol.ErrServiceDisabled, "user not found", nil)
			return
		}
		if req.Role != "" {
			u.Role = req.Role
		}
		if req.Status != "" {
			u.Status = req.Status
		}
		if err := s.st.UpdateUserRole(id, u.Role, u.Status); err != nil {
			writeJSON(w, protocol.ErrInternal, err.Error(), nil)
			return
		}
	}
	writeJSON(w, 0, "ok", nil)
}

func (s *Server) apiDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeJSON(w, protocol.ErrAuthFailed, "invalid id", nil)
		return
	}
	if err := s.st.DeleteUser(id); err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	writeJSON(w, 0, "ok", nil)
}

func (s *Server) apiListClients(w http.ResponseWriter, r *http.Request) {
	clients, err := s.st.ListClients()
	if err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	writeJSON(w, 0, "ok", clients)
}

func (s *Server) apiDeleteClient(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeJSON(w, protocol.ErrAuthFailed, "invalid id", nil)
		return
	}
	s.mu.RLock()
	var sess *AgentSession
	for _, a := range s.agents {
		if int64(a.ClientID) == id {
			sess = a
			break
		}
	}
	s.mu.RUnlock()
	if sess != nil {
		s.removeAgent(sess)
	}
	if err := s.st.DeleteClient(id); err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	writeJSON(w, 0, "ok", nil)
}

func (s *Server) apiDisconnectClient(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeJSON(w, protocol.ErrAuthFailed, "invalid id", nil)
		return
	}
	s.mu.RLock()
	var sess *AgentSession
	for _, a := range s.agents {
		if int64(a.ClientID) == id {
			sess = a
			break
		}
	}
	s.mu.RUnlock()
	if sess != nil {
		s.removeAgent(sess)
	}
	writeJSON(w, 0, "ok", nil)
}

func (s *Server) apiClientServices(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeJSON(w, protocol.ErrAuthFailed, "invalid id", nil)
		return
	}
	svcs, err := s.st.ListServicesByClient(id)
	if err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	writeJSON(w, 0, "ok", svcs)
}

func (s *Server) apiClientRoutes(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeJSON(w, protocol.ErrAuthFailed, "invalid id", nil)
		return
	}
	routes, err := s.st.ListRoutesByClient(id)
	if err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	writeJSON(w, 0, "ok", routes)
}

func (s *Server) apiListTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.st.ListTokens()
	if err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	for i := range tokens {
		tokens[i].SecretHash = "***"
	}
	writeJSON(w, 0, "ok", tokens)
}

func (s *Server) apiCreateToken(w http.ResponseWriter, r *http.Request) {
	c, err := s.authenticate(r)
	if err != nil {
		writeJSON(w, protocol.ErrAuthFailed, err.Error(), nil)
		return
	}
	var req struct {
		Name      string   `json:"name"`
		ClientID  *int64   `json:"client_id"`
		GrantIDs  []int64  `json:"grant_user_ids"`
		ExpiresIn int      `json:"expires_in_seconds"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Name == "" {
		writeJSON(w, protocol.ErrAuthFailed, "name required", nil)
		return
	}
	raw, err := auth.NewToken()
	if err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	t := &store.Token{Name: req.Name, SecretHash: auth.HashToken(s.pepper, raw), OwnerUserID: c.UserID}
	if req.ClientID != nil {
		t.ClientID = nullInt64(*req.ClientID)
	}
	if req.ExpiresIn > 0 {
		t.ExpiresAt = sql.NullTime{Time: time.Now().UTC().Add(time.Duration(req.ExpiresIn) * time.Second), Valid: true}
	}
	grants := append([]int64{c.UserID}, req.GrantIDs...)
	if err := s.st.CreateToken(t, grants); err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	writeJSON(w, 0, "ok", map[string]any{"id": t.ID, "name": t.Name, "token": raw, "client_id": t.ClientID})
}

func (s *Server) apiRevokeToken(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeJSON(w, protocol.ErrAuthFailed, "invalid id", nil)
		return
	}
	if err := s.st.RevokeToken(id); err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	writeJSON(w, 0, "ok", nil)
}

func (s *Server) apiSetTokenGrants(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeJSON(w, protocol.ErrAuthFailed, "invalid id", nil)
		return
	}
	var req struct {
		UserIDs []int64 `json:"user_ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, protocol.ErrAuthFailed, err.Error(), nil)
		return
	}
	if err := s.st.SetTokenGrants(id, req.UserIDs); err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	writeJSON(w, 0, "ok", nil)
}

func (s *Server) apiGetTokenRoutes(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeJSON(w, protocol.ErrAuthFailed, "invalid id", nil)
		return
	}
	rows, err := s.st.DB().Query(`SELECT client_route_id,port_policy,ports FROM token_route_acl WHERE token_id=?`, id)
	if err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	defer rows.Close()
	out := make([]map[string]any, 0)
	for rows.Next() {
		var routeID int64
		var policy string
		var ports sql.NullString
		if err := rows.Scan(&routeID, &policy, &ports); err == nil {
			out = append(out, map[string]any{"client_route_id": routeID, "port_policy": policy, "ports": ports.String})
		}
	}
	writeJSON(w, 0, "ok", out)
}

func (s *Server) apiSetTokenRoutes(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeJSON(w, protocol.ErrAuthFailed, "invalid id", nil)
		return
	}
	var req struct {
		Rules []struct {
			ClientRouteID uint32 `json:"client_route_id"`
			PortPolicy    string `json:"port_policy"`
			Ports         string `json:"ports"`
		} `json:"rules"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, protocol.ErrAuthFailed, err.Error(), nil)
		return
	}
	rules := make([]store.TokenRouteACL, 0, len(req.Rules))
	for _, x := range req.Rules {
		if x.PortPolicy != "all" && x.PortPolicy != "allow" && x.PortPolicy != "deny" {
			writeJSON(w, protocol.ErrAuthFailed, "invalid port_policy", nil)
			return
		}
		if _, err := auth.ParsePorts(x.Ports); err != nil {
			writeJSON(w, protocol.ErrAuthFailed, err.Error(), nil)
			return
		}
		rules = append(rules, store.TokenRouteACL{
			TokenID: id, ClientRouteID: x.ClientRouteID,
			PortPolicy: x.PortPolicy, Ports: nullString(x.Ports),
		})
	}
	if err := s.st.SetTokenRouteACL(id, rules); err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	s.mu.RLock()
	var clientIDs []uint32
	for _, v := range s.visitors {
		if v.TokenID == id {
			clientIDs = append(clientIDs, v.ClientID)
		}
	}
	s.mu.RUnlock()
	for _, cid := range clientIDs {
		s.pushRoutesToVisitors(cid)
	}
	writeJSON(w, 0, "ok", nil)
}

func (s *Server) apiAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("limit")))
	entries, err := s.st.ListAudit(limit)
	if err != nil {
		writeJSON(w, protocol.ErrInternal, err.Error(), nil)
		return
	}
	writeJSON(w, 0, "ok", entries)
}

func (s *Server) apiStats(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	agents := len(s.agents)
	visitors := len(s.visitors)
	var streams int64
	for _, a := range s.agents {
		streams += a.ActiveStreams.Load()
	}
	s.mu.RUnlock()
	writeJSON(w, 0, "ok", map[string]any{
		"online_agents": agents, "online_visitors": visitors, "active_streams": streams,
	})
}
