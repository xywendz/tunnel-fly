package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	content := `listen: ":9443"
port_start: 20000
port_end: 20050
heartbeat_interval: "30s"
cors_origins:
  - "https://admin.example.com"
web_dir: "/srv/tunnel-admin/dist"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != ":9443" || cfg.PortStart != 20000 || cfg.PortEnd != 20050 ||
		cfg.HeartbeatInterval != 30*time.Second || cfg.WebDir != "/srv/tunnel-admin/dist" ||
		len(cfg.CORSOrigins) != 1 || cfg.CORSOrigins[0] != "https://admin.example.com" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	// omitted keys keep defaults
	if cfg.DBPath != "data/tunnel-server.db" || cfg.MaxStreamsPerClient != 10000 || cfg.AdminUser != "admin" {
		t.Fatalf("defaults lost: %+v", cfg)
	}

	bad := filepath.Join(dir, "bad.yml")
	_ = os.WriteFile(bad, []byte("heartbeat_interval: nope\n"), 0o600)
	if _, err := LoadConfigFile(bad); err == nil {
		t.Fatal("expected invalid heartbeat_interval error")
	}

	// Environment variables must not affect configuration.
	t.Setenv("TUNNEL_LISTEN", ":19999")
	t.Setenv("TUNNEL_ADMIN_USER", "envuser")
	cfg2, err := LoadConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.ListenAddr != ":9443" || cfg2.AdminUser != "admin" {
		t.Fatalf("env vars unexpectedly affected config: %+v", cfg2)
	}
}
