package server

import (
	"crypto/rand"
	"encoding/hex"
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

// TestAgentSelfReportedTokenFlow verifies the new pairing model:
//   - Agent sets its own token and reports it on login; the server registers it
//     and binds it to the client, so the client shows up in /api/v1/clients.
//   - First-come-first-served: a second agent reporting the same token is
//     rejected and leaves no phantom client row.
//   - Any authenticated user can use the token to pair as a visitor.
//   - Admin token issuance endpoints are gone.
func TestAgentSelfReportedTokenFlow(t *testing.T) {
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
	agentLogin := func(clientName, token string) *httptest.ResponseRecorder {
		return post("/api/v1/agent/login", fmt.Sprintf(
			`{"username":"admin","password":"testpass123","client_name":%q,"token":%q}`, clientName, token))
	}
	listClients := func() []struct {
		ID      int64  `json:"id"`
		Name    string `json:"name"`
		TokenID *struct {
			Int64 int64 `json:"Int64"`
			Valid bool  `json:"Valid"`
		} `json:"token_id"`
	} {
		rec := authed(http.MethodGet, "/api/v1/clients", "", adminBearer)
		var env struct {
			Code int `json:"code"`
			Data []struct {
				ID      int64  `json:"id"`
				Name    string `json:"name"`
				TokenID *struct {
					Int64 int64 `json:"Int64"`
					Valid bool  `json:"Valid"`
				} `json:"token_id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != 0 {
			t.Fatalf("list clients failed: %s", rec.Body.String())
		}
		return env.Data
	}

	b := make([]byte, 8)
	_, _ = rand.Read(b)
	token := "tkn_" + hex.EncodeToString(b)

	// Empty token is rejected without creating a client.
	empty := agentLogin("no-token", "")
	var emptyEnv struct{ Code uint32 `json:"code"` }
	_ = json.Unmarshal(empty.Body.Bytes(), &emptyEnv)
	if emptyEnv.Code == 0 || len(listClients()) != 0 {
		t.Fatalf("empty token should be rejected without creating a client: %s", empty.Body.String())
	}

	// Agent reports its own token twice; binding stays intact.
	for i := 0; i < 2; i++ {
		rec := agentLogin("office-pc", token)
		var out struct {
			Code int `json:"code"`
			Data struct {
				ClientID uint32 `json:"client_id"`
				TokenID  int64  `json:"token_id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Code != 0 || out.Data.ClientID == 0 {
			t.Fatalf("agent login #%d failed: %s", i+1, rec.Body.String())
		}
		clients := listClients()
		if len(clients) != 1 || clients[0].Name != "office-pc" ||
			clients[0].TokenID == nil || !clients[0].TokenID.Valid || clients[0].TokenID.Int64 != out.Data.TokenID {
			t.Fatalf("agent login #%d lost token binding: %+v", i+1, clients)
		}
	}

	// Duplicate token from another client is rejected (first-come-first-served).
	dup := agentLogin("other-pc", token)
	var dupEnv struct {
		Code    uint32 `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(dup.Body.Bytes(), &dupEnv)
	if dupEnv.Code == 0 || !strings.Contains(dupEnv.Message, "占用") {
		t.Fatalf("duplicate token should be rejected: %s", dup.Body.String())
	}
	if clients := listClients(); len(clients) != 1 {
		t.Fatalf("duplicate token created a phantom client: %+v", clients)
	}

	// Another authenticated user holding the token is accepted by visitor
	// login (no user grant check); only the live WSS session is missing here
	// because this test does not dial /tunnel/agent (covered in e2e tests).
	hash, err := auth.HashPassword("otherpass123")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Store().CreateUser(&store.User{Username: "alice", PasswordHash: hash, Role: "user"}); err != nil {
		t.Fatal(err)
	}
	_ = login("alice", "otherpass123")
	vis := post("/api/v1/visitor/login", fmt.Sprintf(
		`{"username":"alice","password":"otherpass123","token":%q}`, token))
	var visOut struct {
		Code    uint32 `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(vis.Body.Bytes(), &visOut); err != nil || visOut.Code != 2002 {
		t.Fatalf("expected token accepted for another user (client offline), got: %s", vis.Body.String())
	}

	// Admin token endpoints no longer exist.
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
