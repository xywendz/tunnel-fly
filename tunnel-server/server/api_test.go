package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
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
		"/api/v1/tokens",
		"/api/v1/audit",
		"/api/v1/clients/1/services",
		"/api/v1/clients/1/routes",
		"/api/v1/tokens/1/routes",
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
