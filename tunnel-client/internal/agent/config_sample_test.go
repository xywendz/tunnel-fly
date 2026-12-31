package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSampleConfigIsValid(t *testing.T) {
	sample := SampleConfig()

	// Every key in the sample must map to a known Config field.
	dec := yaml.NewDecoder(strings.NewReader(sample))
	dec.KnownFields(true)
	var strict Config
	if err := dec.Decode(&strict); err != nil {
		t.Fatalf("sample config has unknown or malformed fields: %v", err)
	}

	path := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(path, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig(sample): %v", err)
	}
	if cfg.Server.Address == "" || cfg.Client.Token == "" {
		t.Fatalf("sample missing required fields: %+v", cfg)
	}
	if len(cfg.Routes) == 0 || len(cfg.Routes[0].CIDR) == 0 {
		t.Fatalf("sample missing routes: %+v", cfg.Routes)
	}
	if cfg.Client.HeartbeatInterval <= 0 {
		t.Fatalf("normalize did not fill heartbeat_interval")
	}
}
