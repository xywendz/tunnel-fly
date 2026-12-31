// Package visitor implements the access-end host traffic proxy engine.
package visitor

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"tunnel-client/internal/protocol"
)

var envPlaceholder = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func expandEnv(s string) string {
	return envPlaceholder.ReplaceAllStringFunc(s, func(m string) string {
		return os.Getenv(m[2 : len(m)-1])
	})
}

// LocalListener is an optional local TCP listener that forwards to a remote target.
type LocalListener struct {
	Listen string `json:"listen" yaml:"listen"`
	Target string `json:"target" yaml:"target"`
}

// Config configures the visitor engine. Both the nested YAML layout used by
// visitor.yaml.example and the flat layout written by the Windows IPC service
// are accepted.
type Config struct {
	Server struct {
		Address string `yaml:"address"`
	} `yaml:"server"`
	Auth struct {
		HostID   string `yaml:"host_id"`
		Username string `yaml:"username"`
		Password string `yaml:"password"`
		Token    string `yaml:"token"`
	} `yaml:"auth"`
	Mode             string          `yaml:"mode"`
	TunName          string          `yaml:"tun_name"`
	VirtualIP        string          `yaml:"virtual_ip"`
	MTU              int             `yaml:"mtu"`
	ConflictPolicy   string          `yaml:"conflict_policy"`
	FailClosed       bool            `yaml:"fail_closed"`
	LocalListeners   []LocalListener `yaml:"local_listeners"`
	MaxStreams       int             `yaml:"max_streams"`
	NewStreamsPerSec int             `yaml:"new_streams_per_sec"`
	Logging          struct {
		Level string `yaml:"level"`
		File  string `yaml:"file"`
	} `yaml:"logging"`
	// P2P controls direct visitor -> agent file transfer with automatic relay fallback.
	P2P P2PConfig `yaml:"p2p"`

	HeartbeatInterval time.Duration `yaml:"-"`
}

// P2PConfig configures direct file-transfer attempts from the visitor.
type P2PConfig struct {
	Enabled         *bool         `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	ConnectTimeout  time.Duration `json:"connect_timeout,omitempty" yaml:"connect_timeout,omitempty"`
	FailureCooldown time.Duration `json:"failure_cooldown,omitempty" yaml:"failure_cooldown,omitempty"`
}

// IsEnabled reports whether P2P direct attempts are enabled.
func (c *P2PConfig) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }

func (c *P2PConfig) normalize() error {
	if c.ConnectTimeout <= 0 {
		c.ConnectTimeout = 3 * time.Second
	}
	if c.FailureCooldown <= 0 {
		c.FailureCooldown = 60 * time.Second
	}
	return nil
}

func (c *Config) normalize() error {
	c.Server.Address = strings.TrimSpace(expandEnv(c.Server.Address))
	c.Auth.HostID = strings.TrimSpace(expandEnv(c.Auth.HostID))
	c.Auth.Username = strings.TrimSpace(expandEnv(c.Auth.Username))
	c.Auth.Password = expandEnv(c.Auth.Password)
	c.Auth.Token = strings.TrimSpace(expandEnv(c.Auth.Token))
	c.Logging.Level = strings.TrimSpace(expandEnv(c.Logging.Level))
	c.Logging.File = strings.TrimSpace(expandEnv(c.Logging.File))
	if c.Server.Address == "" {
		return fmt.Errorf("server.address is required")
	}
	if c.Auth.Username == "" || c.Auth.Password == "" {
		return fmt.Errorf("auth.username and auth.password are required")
	}
	if c.Auth.Token == "" {
		return fmt.Errorf("auth.token is required")
	}
	hostID, err := protocol.NormalizeHostID(c.Auth.HostID)
	if err != nil {
		return fmt.Errorf("auth.host_id is required (e.g. HOST-1A2B-3C4D-5E6F-7A8B): %w", err)
	}
	c.Auth.HostID = hostID
	if c.Mode == "" {
		c.Mode = "host_proxy"
	}
	if c.TunName == "" {
		c.TunName = "tunnel-fly"
	}
	if c.VirtualIP == "" {
		c.VirtualIP = "198.18.0.2/15"
	}
	if c.MTU == 0 {
		c.MTU = 1420
	}
	if c.ConflictPolicy == "" {
		c.ConflictPolicy = "reject"
	}
	if c.MaxStreams <= 0 {
		c.MaxStreams = 1024
	}
	if c.NewStreamsPerSec <= 0 {
		c.NewStreamsPerSec = 200
	}
	if c.HeartbeatInterval <= 0 {
		c.HeartbeatInterval = 15 * time.Second
	}
	if err := c.P2P.normalize(); err != nil {
		return err
	}
	return nil
}

// LoadConfig reads visitor.yaml, expanding ${ENV_VAR} placeholders in credentials.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read visitor config %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse visitor config %s: %w", path, err)
	}
	var flat struct {
		ServerAddress string `yaml:"server_address"`
		HostID        string `yaml:"host_id"`
		Username      string `yaml:"username"`
		Password      string `yaml:"password"`
		Token         string `yaml:"token"`
	}
	if err := yaml.Unmarshal(b, &flat); err != nil {
		return nil, fmt.Errorf("parse visitor config %s: %w", path, err)
	}
	if cfg.Server.Address == "" && flat.ServerAddress != "" {
		cfg.Server.Address = flat.ServerAddress
	}
	if cfg.Auth.HostID == "" && flat.HostID != "" {
		cfg.Auth.HostID = flat.HostID
	}
	if cfg.Auth.Username == "" && flat.Username != "" {
		cfg.Auth.Username = flat.Username
	}
	if cfg.Auth.Password == "" && flat.Password != "" {
		cfg.Auth.Password = flat.Password
	}
	if cfg.Auth.Token == "" && flat.Token != "" {
		cfg.Auth.Token = flat.Token
	}
	var nested struct {
		Tun struct {
			Name           string `yaml:"name"`
			VirtualIP      string `yaml:"virtual_ip"`
			MTU            int    `yaml:"mtu"`
			ConflictPolicy string `yaml:"conflict_policy"`
			FailClosed     bool   `yaml:"fail_closed"`
		} `yaml:"tun"`
		Limits struct {
			MaxStreams       int `yaml:"max_streams"`
			NewStreamsPerSec int `yaml:"new_streams_per_sec"`
		} `yaml:"limits"`
	}
	if err := yaml.Unmarshal(b, &nested); err != nil {
		return nil, fmt.Errorf("parse visitor config %s: %w", path, err)
	}
	if cfg.TunName == "" && nested.Tun.Name != "" {
		cfg.TunName = nested.Tun.Name
	}
	if cfg.VirtualIP == "" && nested.Tun.VirtualIP != "" {
		cfg.VirtualIP = nested.Tun.VirtualIP
	}
	if cfg.MTU == 0 && nested.Tun.MTU != 0 {
		cfg.MTU = nested.Tun.MTU
	}
	if cfg.ConflictPolicy == "" && nested.Tun.ConflictPolicy != "" {
		cfg.ConflictPolicy = nested.Tun.ConflictPolicy
	}
	if !cfg.FailClosed && nested.Tun.FailClosed {
		cfg.FailClosed = nested.Tun.FailClosed
	}
	if cfg.MaxStreams == 0 && nested.Limits.MaxStreams != 0 {
		cfg.MaxStreams = nested.Limits.MaxStreams
	}
	if cfg.NewStreamsPerSec == 0 && nested.Limits.NewStreamsPerSec != 0 {
		cfg.NewStreamsPerSec = nested.Limits.NewStreamsPerSec
	}
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	return &cfg, nil
}
