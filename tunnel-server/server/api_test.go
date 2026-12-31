package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tunnel-server/auth"
	"tunnel-server/protocol"
	"tunnel-server/store"

	"github.com/hashicorp/yamux"
)

// TestListEndpointsReturnEmptyArrays guards against "data": null on an empty
// database, which caused the Web Admin Dashboard to crash on clients.length.
func TestListEndpointsReturnEmptyArrays(t *testing.T) {
	srv, err := New(Config{
		DBPath:        filepath.Join(t.TempDir(), "test.db"),
		AdminUser:     "admin",
		AdminPassword: "testpass123",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.routes()

	login := httptest.NewRecorder()
	h.ServeHTTP(login, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"testpass123"}`)))
	var out struct {
		Code int `json:"code"`
		Data struct {
			Token string `json:"access_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(login.Body.Bytes(), &out); err != nil || out.Code != 0 || out.Data.Token == "" {
		t.Fatalf("login failed: %s", login.Body.String())
	}

	paths := []string{
		"/api/v1/users",
		"/api/v1/clients",
		"/api/v1/audit",
		"/api/v1/clients/1/services",
		"/api/v1/clients/1/routes",
		"/api/v1/visitors",
	}
	for _, p := range paths {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.Header.Set("Authorization", "Bearer "+out.Data.Token)
		h.ServeHTTP(rec, req)
		var env struct {
			Code int             `json:"code"`
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != 0 {
			t.Fatalf("%s unexpected response: %s", p, rec.Body.String())
		}
		if !strings.HasPrefix(string(env.Data), "[") {
			t.Fatalf("%s expected JSON array, got: %s", p, string(env.Data))
		}
	}
}

// TestAgentHostIdentityAndTokenView verifies the host-scoped pairing model:
//   - Agent registers with self-generated host_id + token (no username/password).
//   - The same token string on a different host_id is accepted (duplicate token
//     issue resolved); the same host_id with a different token is rejected.
//   - Re-registering with the same host_id + token reuses the client row.
//   - Admin/operator can view the plaintext token; plain users are denied and
//     the view is audited.
//   - Visitor login requires host_id + token.
func TestAgentHostIdentityAndTokenView(t *testing.T) {
	srv, err := New(Config{
		DBPath:        filepath.Join(t.TempDir(), "test.db"),
		AdminUser:     "admin",
		AdminPassword: "testpass123",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.routes()

	post := func(path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		return rec
	}
	login := func(user, pass string) string {
		rec := post("/api/v1/auth/login", fmt.Sprintf(`{"username":%q,"password":%q}`, user, pass))
		var out struct {
			Code int `json:"code"`
			Data struct {
				Token string `json:"access_token"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Code != 0 || out.Data.Token == "" {
			t.Fatalf("login %s failed: %s", user, rec.Body.String())
		}
		return out.Data.Token
	}
	authed := func(method, path, body, bearer string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		h.ServeHTTP(rec, req)
		return rec
	}
	adminBearer := login("admin", "testpass123")
	agentRegister := func(hostID, token, clientName string) *httptest.ResponseRecorder {
		return post("/api/v1/agent/login", fmt.Sprintf(
			`{"host_id":%q,"token":%q,"client_name":%q,"os":"linux","arch":"amd64","version":"test"}`, hostID, token, clientName))
	}
	type clientRow struct {
		ID      int64  `json:"id"`
		HostID  string `json:"host_id"`
		Name    string `json:"name"`
		TokenID *struct {
			Int64 int64 `json:"Int64"`
			Valid bool  `json:"Valid"`
		} `json:"token_id"`
	}
	listClients := func() []clientRow {
		rec := authed(http.MethodGet, "/api/v1/clients", "", adminBearer)
		var env struct {
			Code int         `json:"code"`
			Data []clientRow `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != 0 {
			t.Fatalf("list clients failed: %s", rec.Body.String())
		}
		return env.Data
	}
	host1, err := protocol.NewHostID()
	if err != nil {
		t.Fatal(err)
	}
	host2, err := protocol.NewHostID()
	if err != nil {
		t.Fatal(err)
	}
	// Token format and length are intentionally unrestricted: any non-empty
	// string is accepted (spaces, symbols, unicode and 1-char tokens included).
	tokenA := "a b!中文-token"
	tokenB := "x"

	// Invalid host/token are rejected without creating a client.
	if rec := agentRegister("bad-host", tokenA, "bad"); rec.Code == 0 {
		t.Fatalf("invalid host id should be rejected: %s", rec.Body.String())
	}
	if rec := agentRegister(host1, "", "no-token"); rec.Code == 0 {
		t.Fatalf("empty token should be rejected: %s", rec.Body.String())
	}
	if len(listClients()) != 0 {
		t.Fatalf("rejected registrations created phantom clients: %+v", listClients())
	}

	// Same host + token twice reuses the client row.
	var firstID uint32
	for i := 0; i < 2; i++ {
		rec := agentRegister(strings.ToLower(host1), tokenA, "office-pc")
		var out struct {
			Code uint32 `json:"code"`
			Data struct {
				HostID   string `json:"host_id"`
				ClientID uint32 `json:"client_id"`
				TokenID  int64  `json:"token_id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Code != 0 || out.Data.ClientID == 0 {
			t.Fatalf("agent register #%d failed: %s", i+1, rec.Body.String())
		}
		if out.Data.HostID != host1 {
			t.Fatalf("host id not canonicalized: %q", out.Data.HostID)
		}
		if i == 0 {
			firstID = out.Data.ClientID
		} else if out.Data.ClientID != firstID {
			t.Fatalf("re-register changed client id: %d -> %d", firstID, out.Data.ClientID)
		}
		clients := listClients()
		if len(clients) != 1 || clients[0].HostID != host1 || clients[0].Name != "office-pc" ||
			clients[0].TokenID == nil || !clients[0].TokenID.Valid {
			t.Fatalf("agent register #%d client state wrong: %+v", i+1, clients)
		}
	}

	// Same token string on another host is accepted: host_id scopes the token.
	rec2 := agentRegister(host2, tokenA, "branch-pc")
	var out2 struct {
		Code uint32 `json:"code"`
		Data struct {
			ClientID uint32 `json:"client_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &out2); err != nil || out2.Code != 0 || out2.Data.ClientID == 0 || out2.Data.ClientID == firstID {
		t.Fatalf("same token on another host should be accepted: %s", rec2.Body.String())
	}
	if clients := listClients(); len(clients) != 2 {
		t.Fatalf("expected 2 clients, got %+v", clients)
	}

	// Same host with a different token is rejected.
	conflict := agentRegister(host1, tokenB, "hijack")
	var conflictEnv struct {
		Code    uint32 `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(conflict.Body.Bytes(), &conflictEnv)
	if conflictEnv.Code == 0 || !strings.Contains(conflictEnv.Message, "占用") {
		t.Fatalf("host id with different token should be rejected: %s", conflict.Body.String())
	}
	if clients := listClients(); len(clients) != 2 {
		t.Fatalf("conflict registration changed client count: %+v", clients)
	}

	// Admin can view the plaintext token; the response is audited.
	tokenRec := authed(http.MethodGet, fmt.Sprintf("/api/v1/clients/%d/token", firstID), "", adminBearer)
	var tokenEnv struct {
		Code int `json:"code"`
		Data struct {
			HostID string `json:"host_id"`
			Token  string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(tokenRec.Body.Bytes(), &tokenEnv); err != nil || tokenEnv.Code != 0 ||
		tokenEnv.Data.Token != tokenA || tokenEnv.Data.HostID != host1 {
		t.Fatalf("view token failed: %s", tokenRec.Body.String())
	}
	auditRec := authed(http.MethodGet, "/api/v1/audit?limit=20", "", adminBearer)
	if !strings.Contains(auditRec.Body.String(), `"view_token"`) {
		t.Fatalf("view_token audit entry missing: %s", auditRec.Body.String())
	}

	// Plain users cannot view tokens and can pair as visitor with host_id + token.
	hash, err := auth.HashPassword("otherpass123")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Store().CreateUser(&store.User{Username: "alice", PasswordHash: hash, Role: "user"}); err != nil {
		t.Fatal(err)
	}
	aliceBearer := login("alice", "otherpass123")
	denied := authed(http.MethodGet, fmt.Sprintf("/api/v1/clients/%d/token", firstID), "", aliceBearer)
	var deniedEnv struct {
		Code int `json:"code"`
	}
	_ = json.Unmarshal(denied.Body.Bytes(), &deniedEnv)
	if deniedEnv.Code == 0 {
		t.Fatalf("plain user should not view tokens: %s", denied.Body.String())
	}
	vis := post("/api/v1/visitor/login", fmt.Sprintf(
		`{"username":"alice","password":"otherpass123","host_id":%q,"token":%q}`, host1, tokenA))
	var visOut struct {
		Code    uint32 `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(vis.Body.Bytes(), &visOut); err != nil || visOut.Code != 2002 {
		t.Fatalf("expected token accepted for another user (client offline), got: %s", vis.Body.String())
	}
	wrong := post("/api/v1/visitor/login", fmt.Sprintf(
		`{"username":"alice","password":"otherpass123","host_id":%q,"token":%q}`, host1, tokenB))
	var wrongOut struct {
		Code uint32 `json:"code"`
	}
	_ = json.Unmarshal(wrong.Body.Bytes(), &wrongOut)
	if wrongOut.Code != 2001 {
		t.Fatalf("wrong token should be rejected with 2001, got: %s", wrong.Body.String())
	}
	noHost := post("/api/v1/visitor/login", fmt.Sprintf(
		`{"username":"alice","password":"otherpass123","token":%q}`, tokenA))
	var noHostOut struct {
		Code uint32 `json:"code"`
	}
	_ = json.Unmarshal(noHost.Body.Bytes(), &noHostOut)
	if noHostOut.Code != 2001 {
		t.Fatalf("missing host_id should be rejected with 2001, got: %s", noHost.Body.String())
	}

	// Legacy admin token endpoints remain removed.
	for _, p := range []string{"/api/v1/tokens", "/api/v1/tokens/1/routes"} {
		rec := authed(http.MethodGet, p, "", adminBearer)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s should be removed, got HTTP %d", p, rec.Code)
		}
	}
}

func TestVisitorSessionListAndDisconnect(t *testing.T) {
	srv, err := New(Config{
		DBPath:        filepath.Join(t.TempDir(), "test.db"),
		AdminUser:     "admin",
		AdminPassword: "testpass123",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.routes()

	login := httptest.NewRecorder()
	h.ServeHTTP(login, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"testpass123"}`)))
	var authOut struct {
		Code int `json:"code"`
		Data struct {
			Token string `json:"access_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(login.Body.Bytes(), &authOut); err != nil || authOut.Code != 0 {
		t.Fatalf("login failed: %s", login.Body.String())
	}
	bearer := authOut.Data.Token

	c := &store.Client{UserID: 1, Name: "office-pc"}
	if err := srv.st.UpsertClient(c); err != nil {
		t.Fatal(err)
	}
	tok := &store.Token{Name: "t1", SecretHash: "hash", OwnerUserID: 1}
	if err := srv.st.CreateToken(tok, []int64{1}); err != nil {
		t.Fatal(err)
	}

	a, b := net.Pipe()
	defer a.Close()
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	ys, err := yamux.Server(b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ys.Close()

	srv.visitors["vis-1"] = &VisitorSession{
		ID: "vis-1", UserID: 1, TokenID: tok.ID, ClientID: uint32(c.ID),
		RemoteIP: "127.0.0.1", AccessMode: "host_proxy",
		StartedAt: time.Now().UTC(), Session: ys,
	}

	list := func() []visitorView {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/visitors", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		h.ServeHTTP(rec, req)
		var env struct {
			Code int          `json:"code"`
			Data []visitorView `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != 0 {
			t.Fatalf("list visitors failed: %s", rec.Body.String())
		}
		return env.Data
	}

	got := list()
	if len(got) != 1 || got[0].ID != "vis-1" || got[0].Username != "admin" ||
		got[0].ClientName != "office-pc" || got[0].TokenID != tok.ID || got[0].StartedAt.IsZero() {
		t.Fatalf("unexpected visitor view: %+v", got)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/visitors/vis-1/disconnect", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	h.ServeHTTP(rec, req)
	var env struct{ Code int `json:"code"` }
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != 0 {
		t.Fatalf("disconnect visitor failed: %s", rec.Body.String())
	}
	if got := list(); len(got) != 0 {
		t.Fatalf("visitor still listed after disconnect: %+v", got)
	}
}
