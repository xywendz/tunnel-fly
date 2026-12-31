//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tunnel-client/internal/protocol"
)

func TestConfigRoundTripSingleEndAndVisitorTargets(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	sys := SystemConfig{ServerAddress: "wss://example.com:8443", Remember: true, Username: "alice", Password: "user-pass"}
	end := ControlledEnd{
		Name: "office", HostID: "HOST-1111-2222-3333-4444", Token: "secret-token-1",
		Routes: []protocol.Route{{Name: "lan", CIDR: "192.168.1.0/24", PortPolicy: "all", Enabled: true}},
	}
	targets := VisitorTargets{
		Selected: "v2",
		Targets: []VisitorTarget{
			{ID: "v1", Name: "办公室", HostID: "HOST-1111-2222-3333-4444", Token: "visitor-token-1"},
			{ID: "v2", Name: "家里", HostID: "HOST-5555-6666-7777-8888", Token: "visitor-token-2"},
		},
	}
	vis := defaultVisitorConfig()
	if err := SaveConfig(sys, "user-pass", end, vis, targets); err != nil {
		t.Fatal(err)
	}
	p, _ := configPath()
	b, _ := os.ReadFile(p)
	for _, plain := range []string{"secret-token-1", "visitor-token-1", "visitor-token-2", "user-pass"} {
		if strings.Contains(string(b), plain) {
			t.Fatalf("plaintext secret %q leaked into config", plain)
		}
	}
	gotSys, gotPass, gotEnd, gotVis, gotTargets, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if gotSys.ServerAddress != sys.ServerAddress || gotPass != "user-pass" || gotSys.Password != "user-pass" || !gotSys.Remember {
		t.Fatalf("system/credentials mismatch: %+v pass=%q", gotSys, gotPass)
	}
	if gotEnd.Name != "office" || gotEnd.HostID != "HOST-1111-2222-3333-4444" || gotEnd.Token != "secret-token-1" || len(gotEnd.Routes) != 1 {
		t.Fatalf("end mismatch: %+v", gotEnd)
	}
	if gotVis.Mode != vis.Mode || gotVis.MTU != vis.MTU {
		t.Fatalf("visitor mismatch: %+v", gotVis)
	}
	if gotTargets.Selected != "v2" || len(gotTargets.Targets) != 2 ||
		gotTargets.Targets[0].Name != "办公室" || gotTargets.Targets[0].HostID != "HOST-1111-2222-3333-4444" || gotTargets.Targets[0].Token != "visitor-token-1" ||
		gotTargets.Targets[1].HostID != "HOST-5555-6666-7777-8888" || gotTargets.Targets[1].Token != "visitor-token-2" {
		t.Fatalf("visitor targets mismatch: %+v", gotTargets)
	}
}

func TestPasswordAlwaysKeptLocallyEvenWhenRememberFalse(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	sys := SystemConfig{ServerAddress: "wss://example.com:8443", Username: "alice", Remember: false, Password: "secret-pass"}
	if err := SaveConfig(sys, "secret-pass", ControlledEnd{}, defaultVisitorConfig(), VisitorTargets{}); err != nil {
		t.Fatal(err)
	}
	p, _ := configPath()
	b, _ := os.ReadFile(p)
	if strings.Contains(string(b), "secret-pass") {
		t.Fatal("plaintext password leaked into config")
	}
	gotSys, gotPass, _, _, _, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if gotPass != "secret-pass" || gotSys.Password != "secret-pass" || !gotSys.Remember {
		t.Fatalf("expected locally kept credentials: %+v pass=%q", gotSys, gotPass)
	}
}

func TestLegacyConfigMigration(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	tokEnc, err := dpapiProtect("legacy-token")
	if err != nil {
		t.Fatal(err)
	}
	visTokEnc, err := dpapiProtect("legacy-visitor-token")
	if err != nil {
		t.Fatal(err)
	}
	legacy := `{
		"server_address": "wss://old.example.com:8443",
		"client_name": "old-agent",
		"token_enc": "` + tokEnc + `",
		"visitor_token_enc": "` + visTokEnc + `",
		"agent_routes": [{"name":"lan","cidr":"192.168.1.0/24","port_policy":"all","enabled":true}],
		"mode": "local_listen",
		"tun_name": "OldTUN",
		"mtu": 1400
	}`
	p, _ := configPath()
	if err := os.WriteFile(filepath.Clean(p), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, end, vis, targets, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if end.Name != "old-agent" || end.Token != "legacy-token" || len(end.Routes) != 1 {
		t.Fatalf("legacy end not migrated: %+v", end)
	}
	if vis.Mode != "local_listen" || vis.TunName != "OldTUN" || vis.MTU != 1400 {
		t.Fatalf("legacy visitor not migrated: %+v", vis)
	}
	if len(targets.Targets) != 1 || targets.Targets[0].Token != "legacy-visitor-token" || targets.Selected != "default" {
		t.Fatalf("legacy visitor token not migrated: %+v", targets)
	}
}

func TestLegacyMultiEndsMigrationUsesFirst(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	t1, _ := dpapiProtect("first-token")
	t2, _ := dpapiProtect("second-token")
	legacy := `{
		"server_address": "wss://old.example.com:8443",
		"ends": [
			{"name":"first","token_enc":"` + t1 + `"},
			{"name":"second","token_enc":"` + t2 + `"}
		]
	}`
	p, _ := configPath()
	if err := os.WriteFile(filepath.Clean(p), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, end, _, _, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if end.Name != "first" || end.Token != "first-token" {
		t.Fatalf("expected first legacy end only: %+v", end)
	}
}
