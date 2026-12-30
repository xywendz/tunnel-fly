package server

import (
	"bytes"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// cors wraps the API handler so tunnel-admin can be served from a separate origin.
func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && len(s.cfg.CORSOrigins) > 0 {
			for _, allowed := range s.cfg.CORSOrigins {
				if allowed == "*" {
					w.Header().Set("Access-Control-Allow-Origin", "*")
					break
				}
				if allowed == origin {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Add("Vary", "Origin")
					break
				}
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Max-Age", "86400")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// serveStaticSPA optionally serves the built tunnel-admin/dist directory.
// In a separated deployment nginx serves tunnel-admin, so WebDir is empty and
// tunnel-server exposes only REST + WSS endpoints.
func (s *Server) serveStaticSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/tunnel/") {
		writeJSON(w, 404, "not found", nil)
		return
	}
	root, err := filepath.Abs(s.cfg.WebDir)
	if err != nil {
		http.Error(w, "web dir unavailable", http.StatusInternalServerError)
		return
	}
	rel := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if rel == "" || rel == "." {
		rel = "index.html"
	}
	full := filepath.Join(root, filepath.FromSlash(rel))
	// Prevent path traversal outside WebDir.
	if !strings.HasPrefix(full, root+string(os.PathSeparator)) && full != root {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if info, err := os.Stat(full); err == nil && !info.IsDir() {
		data, err := os.ReadFile(full)
		if err == nil {
			http.ServeContent(w, r, rel, info.ModTime(), bytes.NewReader(data))
			return
		}
	}
	data, err := os.ReadFile(filepath.Join(root, "index.html"))
	if err != nil {
		http.Error(w, "web assets unavailable", http.StatusNotFound)
		return
	}
	http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(data))
}
