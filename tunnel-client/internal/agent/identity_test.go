package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestResolveIdentityGeneratesPersistsAndReusesHostID(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state", "agent-state.json")
	cfg := &Config{}
	cfg.Server.Address = "wss://example.com:443"
	cfg.Client.Token = "tkn_configured_123456"
	cfg.Client.StateFile = state

	hostID, token, gotState, err := resolveIdentity(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if gotState != state {
		t.Fatalf("state file = %q, want %q", gotState, state)
	}
	if !strings.HasPrefix(hostID, "HOST-") || len(hostID) != len("HOST-0000-0000-0000-0000") {
		t.Fatalf("unexpected host id %q", hostID)
	}
	if token != "tkn_configured_123456" {
		t.Fatalf("token = %q, want configured value", token)
	}
	info, err := os.Stat(state)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode = %o, want 600", info.Mode().Perm())
	}
	// Only the host id is persisted; the token stays in the config file.
	b, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	if raw["host_id"] != hostID {
		t.Fatalf("state file host_id = %v, want %q", raw["host_id"], hostID)
	}
	if _, has := raw["token"]; has {
		t.Fatalf("token must not be persisted in state file: %s", b)
	}

	// A second resolve must reuse the persisted host id.
	host2, token2, _, err := resolveIdentity(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if host2 != hostID || token2 != token {
		t.Fatalf("identity not reused: %q/%q vs %q/%q", host2, token2, hostID, token)
	}
}

func TestResolveIdentityRequiresConfiguredToken(t *testing.T) {
	cfg := &Config{}
	cfg.Server.Address = "wss://example.com:443"
	cfg.Client.StateFile = filepath.Join(t.TempDir(), "agent-state.json")
	if _, _, _, err := resolveIdentity(cfg); err == nil || !strings.Contains(err.Error(), "client.token") {
		t.Fatalf("expected missing token error, got %v", err)
	}
	cfg.Client.Token = "   "
	if _, _, _, err := resolveIdentity(cfg); err == nil || !strings.Contains(err.Error(), "client.token") {
		t.Fatalf("expected whitespace-only token error, got %v", err)
	}
}

func TestResolveIdentityAcceptsAnyNonEmptyToken(t *testing.T) {
	long := strings.Repeat("x", 1024)
	for _, tok := range []string{"a", "short", "has space in it", "p@ss/w0rd!中文", "tkn_" + strings.Repeat("ab", 64), long} {
		cfg := &Config{}
		cfg.Server.Address = "wss://example.com:443"
		cfg.Client.HostID = "HOST-1111-2222-3333-4444"
		cfg.Client.Token = tok
		gotHost, gotToken, _, err := resolveIdentity(cfg)
		if err != nil {
			t.Fatalf("token %q rejected: %v", tok, err)
		}
		if gotHost != "HOST-1111-2222-3333-4444" || gotToken != tok {
			t.Fatalf("identity mismatch for token %q: %q %q", tok, gotHost, gotToken)
		}
	}
}

func TestResolveIdentityExplicitHostWinsWithoutStateFile(t *testing.T) {
	state := filepath.Join(t.TempDir(), "agent-state.json")
	cfg := &Config{}
	cfg.Server.Address = "wss://example.com:443"
	cfg.Client.HostID = "host-1a2b-3c4d-5e6f-7a8b"
	cfg.Client.Token = "tkn_explicit_12345678"
	cfg.Client.StateFile = state

	hostID, token, gotState, err := resolveIdentity(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if hostID != "HOST-1A2B-3C4D-5E6F-7A8B" || token != "tkn_explicit_12345678" || gotState != "" {
		t.Fatalf("explicit identity mismatch: %q %q %q", hostID, token, gotState)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("state file should not be created, stat err=%v", err)
	}
}

func TestResolveIdentityRejectsCorruptStateFile(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "agent-state.json")
	if err := os.WriteFile(state, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	cfg.Server.Address = "wss://example.com:443"
	cfg.Client.Token = "tkn_configured_123456"
	cfg.Client.StateFile = state
	if _, _, _, err := resolveIdentity(cfg); err == nil {
		t.Fatal("corrupt state file accepted")
	}
}

func TestResolveIdentityRejectsInvalidExplicitHostID(t *testing.T) {
	cfg := &Config{}
	cfg.Server.Address = "wss://example.com:443"
	cfg.Client.HostID = "HOST-NOT-VALID"
	cfg.Client.Token = "tkn_configured_123456"
	if _, _, _, err := resolveIdentity(cfg); err == nil {
		t.Fatal("invalid explicit host id accepted")
	}
}

func TestStateFileFormat(t *testing.T) {
	state := filepath.Join(t.TempDir(), "agent-state.json")
	if err := writeIdentity(state, agentIdentity{HostID: "HOST-1111-2222-3333-4444"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got["host_id"] != "HOST-1111-2222-3333-4444" {
		t.Fatalf("unexpected state file: %s", b)
	}
}
