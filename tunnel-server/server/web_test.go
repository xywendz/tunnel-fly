package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSeparatedFrontendAndCORS(t *testing.T) {
	// Default: backend exposes API only, no embedded SPA
	srv, err := New(Config{DBPath: filepath.Join(t.TempDir(), "test.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.routes()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "<html") {
		t.Fatalf("root should not serve SPA when WebDir is empty: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// With CORS enabled, cross-origin admin can call the API
	srv2, err := New(Config{
		DBPath:      filepath.Join(t.TempDir(), "test.db"),
		CORSOrigins: []string{"https://admin.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()
	req := httptest.NewRequest(http.MethodOptions, "/api/v1/auth/login", nil)
	req.Header.Set("Origin", "https://admin.example.com")
	req.Header.Set("Access-Control-Request-Method", "POST")
	rec = httptest.NewRecorder()
	srv2.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "https://admin.example.com" {
		t.Fatalf("CORS preflight failed: code=%d headers=%v", rec.Code, rec.Header())
	}

	// Optional static hosting of tunnel-admin/dist
	webDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<html>TunnelFly Admin</html>"), 0o600)
	_ = os.MkdirAll(filepath.Join(webDir, "assets"), 0o700)
	_ = os.WriteFile(filepath.Join(webDir, "assets", "app.js"), []byte("console.log('ok')"), 0o600)
	srv3, err := New(Config{DBPath: filepath.Join(t.TempDir(), "test.db"), WebDir: webDir})
	if err != nil {
		t.Fatal(err)
	}
	defer srv3.Close()
	h3 := srv3.routes()

	rec = httptest.NewRecorder()
	h3.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/tokens", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "TunnelFly Admin") {
		t.Fatalf("SPA fallback failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h3.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/app.js", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "console.log") {
		t.Fatalf("static asset failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h3.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/nonexistent", nil))
	if rec.Code == 200 || strings.Contains(rec.Body.String(), "<html") {
		t.Fatalf("unknown API path served SPA: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestListenAddrDefaultsToIPv4(t *testing.T) {
	srv, err := New(Config{DBPath: filepath.Join(t.TempDir(), "test.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if srv.cfg.ListenAddr != "0.0.0.0:443" {
		t.Fatalf("default ListenAddr = %q, want 0.0.0.0:443", srv.cfg.ListenAddr)
	}

	srv2, err := New(Config{DBPath: filepath.Join(t.TempDir(), "test.db"), ListenAddr: ":8443"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()
	if srv2.cfg.ListenAddr != "0.0.0.0:8443" {
		t.Fatalf("wildcard ListenAddr = %q, want 0.0.0.0:8443", srv2.cfg.ListenAddr)
	}
}
