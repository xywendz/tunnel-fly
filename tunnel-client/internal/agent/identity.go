package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"tunnel-client/internal/protocol"
)

type agentIdentity struct {
	HostID string `json:"host_id"`
}

// defaultStateFile returns the path used to persist the auto-generated host
// id. systemd's StateDirectory is preferred so the file survives restarts
// under ProtectHome/ProtectSystem hardening.
func defaultStateFile() string {
	if dirs := strings.TrimSpace(os.Getenv("STATE_DIRECTORY")); dirs != "" {
		for _, dir := range strings.Split(dirs, string(os.PathListSeparator)) {
			if dir = strings.TrimSpace(dir); dir != "" {
				return filepath.Join(dir, "agent-state.json")
			}
		}
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "tunnel-fly", "agent-state.json")
	}
	return "agent-state.json"
}

// resolveIdentity resolves the controlled-end identity. The pairing token must
// be configured explicitly in agent.yaml (client.token); a missing token is a
// startup error. Token format and length are not restricted (any non-empty
// string after trimming is accepted). The host id is taken from client.host_id
// when set, otherwise it is loaded from (or generated and persisted to) the
// state file.
func resolveIdentity(cfg *Config) (hostID, token, stateFile string, err error) {
	token = strings.TrimSpace(cfg.Client.Token)
	if token == "" {
		return "", "", "", errors.New("client.token is required: 请在配置文件中配置配对 token（client.token）")
	}

	if cfgHost := strings.TrimSpace(cfg.Client.HostID); cfgHost != "" {
		hostID, err = protocol.NormalizeHostID(cfgHost)
		if err != nil {
			return "", "", "", fmt.Errorf("client.host_id: %w", err)
		}
		return hostID, token, "", nil
	}

	stateFile = strings.TrimSpace(cfg.Client.StateFile)
	if stateFile == "" {
		stateFile = defaultStateFile()
	}
	var saved agentIdentity
	persist := false
	if b, readErr := os.ReadFile(stateFile); readErr == nil {
		if err := json.Unmarshal(b, &saved); err != nil {
			return "", "", "", fmt.Errorf("parse agent identity %s: %w", stateFile, err)
		}
	} else if errors.Is(readErr, os.ErrNotExist) {
		persist = true
	} else {
		return "", "", "", fmt.Errorf("read agent identity %s: %w", stateFile, readErr)
	}

	if strings.TrimSpace(saved.HostID) != "" {
		hostID, err = protocol.NormalizeHostID(saved.HostID)
		if err != nil {
			return "", "", "", fmt.Errorf("agent identity %s: %w", stateFile, err)
		}
	} else {
		if hostID, err = protocol.NewHostID(); err != nil {
			return "", "", "", fmt.Errorf("generate host id: %w", err)
		}
		persist = true
	}
	if persist {
		if err := writeIdentity(stateFile, agentIdentity{HostID: hostID}); err != nil {
			return "", "", "", err
		}
	}
	return hostID, token, stateFile, nil
}

func writeIdentity(path string, id agentIdentity) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create agent state dir: %w", err)
		}
	}
	b, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return fmt.Errorf("write agent identity %s: %w", path, err)
	}
	return nil
}
