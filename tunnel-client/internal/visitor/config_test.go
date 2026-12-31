package visitor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigNestedAndFlat(t *testing.T) {
	nested := `server:
  address: "wss://example.com:443"
auth:
  host_id: "host-1a2b-3c4d-5e6f-7a8b"
  username: "ops"
  password: "${TUNNEL_TEST_PASS}"
  token: "${TUNNEL_TEST_TOKEN}"
mode: "host_proxy"
tun:
  name: "tf0"
  virtual_ip: "198.18.0.2/15"
  mtu: 1400
  failover: true
limits:
  max_streams: 128
  new_streams_per_sec: 20
`
	t.Setenv("TUNNEL_TEST_PASS", "secret")
	t.Setenv("TUNNEL_TEST_TOKEN", "tkn")
	p := filepath.Join(t.TempDir(), "visitor.yaml")
	if err := os.WriteFile(p, []byte(nested), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Auth.HostID != "HOST-1A2B-3C4D-5E6F-7A8B" || cfg.Auth.Password != "secret" || cfg.Auth.Token != "tkn" || cfg.TunName != "tf0" ||
		cfg.MTU != 1400 || cfg.MaxStreams != 128 || cfg.NewStreamsPerSec != 20 {
		t.Fatalf("nested config mismatch: %+v", cfg)
	}

	flat := `server_address: "wss://example.com:443"
host_id: "HOST-1111-2222-3333-4444"
username: "ops"
password: "pw"
token: "tk"
mode: "host_proxy"
tun_name: "tf1"
virtual_ip: "198.18.0.2/15"
mtu: 1420
conflict_policy: "reject"
max_streams: 256
new_streams_per_sec: 50
`
	if err := os.WriteFile(p, []byte(flat), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TunName != "tf1" || cfg.MTU != 1420 || cfg.Server.Address != "wss://example.com:443" ||
		cfg.Auth.HostID != "HOST-1111-2222-3333-4444" {
		t.Fatalf("flat config mismatch: %+v", cfg)
	}

	missingHost := `server_address: "wss://example.com:443"
username: "ops"
password: "pw"
token: "tkn_12345678"
`
	if err := os.WriteFile(p, []byte(missingHost), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(p); err == nil {
		t.Fatal("expected error when auth.host_id is missing")
	}
}
