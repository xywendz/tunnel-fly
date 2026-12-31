package server

import (
	"net/http"
	"sort"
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

// apiClientToken returns the plaintext pairing token of a controlled end for
// administrators. Access is restricted to admin/operator and every view is
// written to the audit log.
func (s *Server) apiClientToken(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeJSON(w, protocol.ErrAuthFailed, "invalid id", nil)
		return
	}
	c, err := s.st.ClientByID(id)
	if err != nil {
		writeJSON(w, protocol.ErrServiceDisabled, "被控端不存在", nil)
		return
	}
	if c.HostID == "" || !c.TokenID.Valid {
		writeJSON(w, protocol.ErrTokenInvalid, "该被控端尚未登记主机ID与 token", nil)
		return
	}
	tok, err := s.st.TokenByID(c.TokenID.Int64)
	if err != nil {
		writeJSON(w, protocol.ErrTokenInvalid, "该被控端未找到绑定的 token", nil)
		return
	}
	if tok.SecretEnc == "" {
		writeJSON(w, protocol.ErrTokenInvalid, "该被控端为旧版本登记，未保存可查看的 token；请升级被控端后重新登记", nil)
		return
	}
	token, err := auth.DecryptToken(s.pepper, tok.SecretEnc)
	if err != nil {
		writeJSON(w, protocol.ErrInternal, "token 解密失败: "+err.Error(), nil)
		return
	}
	var uid int64
	if claims, err := s.authenticate(r); err == nil {
		uid = claims.UserID
	}
	s.audit(store.AuditEntry{
		UserID: nullInt64(uid), ClientID: nullInt64(id),
		Action: "view_token", Result: "allow",
	})
	writeJSON(w, 0, "ok", map[string]any{
		"client_id": id, "name": c.Name, "host_id": c.HostID, "token": token,
	})
}

type visitorView struct {
	ID            string    `json:"id"`
	UserID        int64     `json:"user_id"`
	Username      string    `json:"username"`
	TokenID       int64     `json:"token_id"`
	ClientID      uint32    `json:"client_id"`
	ClientName    string    `json:"client_name"`
	RemoteIP      string    `json:"remote_ip"`
	AccessMode    string    `json:"access_mode"`
	StartedAt     time.Time `json:"started_at"`
	ActiveStreams int64     `json:"active_streams"`
}

func (s *Server) apiListVisitors(w http.ResponseWriter, r *http.Request) {
	clientNames := make(map[uint32]string)
	if clients, err := s.st.ListClients(); err == nil {
		for _, c := range clients {
			clientNames[uint32(c.ID)] = c.Name
		}
	}
	userNames := make(map[int64]string)
	if users, err := s.st.ListUsers(); err == nil {
		for _, u := range users {
			userNames[u.ID] = u.Username
		}
	}

	s.mu.RLock()
	sessions := make([]*VisitorSession, 0, len(s.visitors))
	for _, v := range s.visitors {
		sessions = append(sessions, v)
	}
	s.mu.RUnlock()

	sort.Slice(sessions, func(i, j int) bool {
		return sessions[i].StartedAt.Before(sessions[j].StartedAt)
	})
	out := make([]visitorView, 0, len(sessions))
	for _, v := range sessions {
		out = append(out, visitorView{
			ID:            v.ID,
			UserID:        v.UserID,
			Username:      userNames[v.UserID],
			TokenID:       v.TokenID,
			ClientID:      v.ClientID,
			ClientName:    clientNames[v.ClientID],
			RemoteIP:      v.RemoteIP,
			AccessMode:    v.AccessMode,
			StartedAt:     v.StartedAt,
			ActiveStreams: v.ActiveStreams.Load(),
		})
	}
	writeJSON(w, 0, "ok", out)
}

func (s *Server) apiDisconnectVisitor(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	v, ok := s.visitors[id]
	if ok {
		delete(s.visitors, id)
	}
	s.mu.Unlock()
	if ok && v.Session != nil {
		_ = v.Session.Close()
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
