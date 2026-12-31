package ipc

import "testing"

func TestConfigToVisitorConfig(t *testing.T) {
	raw := &Config{
		ServerAddress: "wss://example.com:443",
		HostID:        "HOST-1111-2222-3333-4444",
		Username:      "ops",
		Password:      "pw",
		Token:         "tkn",
		Mode:          "host_proxy",
		TunName:       "tf0",
		VirtualIP:     "198.18.0.2/15",
		MTU:           1420,
		ConflictPolicy: "reject",
		FailClosed:    true,
		MaxStreams:    128,
		NewStreamsPerSec: 20,
		LocalListeners: []LocalListener{{Listen: "127.0.0.1:8080", Target: "192.168.1.10:80"}},
	}
	cfg, err := raw.ToVisitorConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Address != raw.ServerAddress || cfg.Auth.HostID != raw.HostID || cfg.Auth.Token != raw.Token ||
		cfg.MTU != 1420 || cfg.MaxStreams != 128 || len(cfg.LocalListeners) != 1 ||
		cfg.LocalListeners[0].Target != "192.168.1.10:80" {
		t.Fatalf("converted config mismatch: %+v", cfg)
	}
	if _, err := (&Config{}).ToVisitorConfig(); err == nil {
		t.Fatal("expected validation error for empty config")
	}
	noHost := *raw
	noHost.HostID = ""
	if _, err := noHost.ToVisitorConfig(); err == nil {
		t.Fatal("expected validation error when host_id is missing")
	}
}
