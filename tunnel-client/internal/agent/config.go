// Package agent implements the zero-privilege controlled-end daemon.
package agent

import (
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"tunnel-client/internal/protocol"
)

type Config struct {
	Server struct {
		Address            string `yaml:"address"`
		CACert             string `yaml:"ca_file,omitempty"`
		InsecureSkipVerify bool   `yaml:"insecure_skip_verify,omitempty"`
	} `yaml:"server"`
	Client struct {
		Name string `yaml:"name"`
		// HostID and Token identify this controlled end. When empty they are
		// generated on first start and persisted to StateFile (or the default
		// state path); both may also be supplied explicitly.
		HostID            string        `yaml:"host_id,omitempty"`
		Token             string        `yaml:"token,omitempty"`
		StateFile         string        `yaml:"state_file,omitempty"`
		HeartbeatInterval time.Duration `yaml:"heartbeat_interval"`
		ReconnectMin      time.Duration `yaml:"reconnect_min"`
		ReconnectMax      time.Duration `yaml:"reconnect_max"`
	} `yaml:"client"`
	Services []protocol.Service `yaml:"services"`
	Routes   []protocol.Route   `yaml:"routes"`
	// FileTransfer configures inbound file pushes from paired visitors.
	FileTransfer FileTransferConfig `yaml:"file_transfer"`
	// P2P configures direct visitor -> agent file transfer over a dedicated
	// TCP listener, with automatic fallback to the server relay.
	P2P     P2PConfig `yaml:"p2p"`
	Logging struct {
		Level string `yaml:"level"`
		File  string `yaml:"file"`
	} `yaml:"logging"`
}

var envPlaceholder = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func expandEnv(s string) string {
	return envPlaceholder.ReplaceAllStringFunc(s, func(m string) string {
		name := m[2 : len(m)-1]
		return os.Getenv(name)
	})
}

func (c *Config) normalize() error {
	c.Server.Address = strings.TrimSpace(expandEnv(c.Server.Address))
	c.Client.Name = strings.TrimSpace(expandEnv(c.Client.Name))
	c.Client.HostID = strings.TrimSpace(expandEnv(c.Client.HostID))
	c.Client.Token = strings.TrimSpace(expandEnv(c.Client.Token))
	c.Client.StateFile = strings.TrimSpace(expandEnv(c.Client.StateFile))
	c.Logging.Level = strings.TrimSpace(expandEnv(c.Logging.Level))
	c.Logging.File = strings.TrimSpace(expandEnv(c.Logging.File))
	if c.Client.Name == "" {
		c.Client.Name, _ = os.Hostname()
	}
	if c.Client.Name == "" {
		c.Client.Name = "agent-" + runtime.GOOS
	}
	if c.Client.HeartbeatInterval <= 0 {
		c.Client.HeartbeatInterval = 15 * time.Second
	}
	if c.Client.ReconnectMin <= 0 {
		c.Client.ReconnectMin = time.Second
	}
	if c.Client.ReconnectMax <= 0 {
		c.Client.ReconnectMax = 30 * time.Second
	}
	if c.Client.ReconnectMax < c.Client.ReconnectMin {
		c.Client.ReconnectMax = c.Client.ReconnectMin
	}
	for i := range c.Routes {
		c.Routes[i].CIDR = strings.TrimSpace(c.Routes[i].CIDR)
		c.Routes[i].PortPolicy = strings.TrimSpace(c.Routes[i].PortPolicy)
		if c.Routes[i].PortPolicy == "" {
			c.Routes[i].PortPolicy = "all"
		}
	}
	for i := range c.Services {
		c.Services[i].Protocol = strings.TrimSpace(c.Services[i].Protocol)
		if c.Services[i].Protocol == "" {
			c.Services[i].Protocol = "raw_tcp"
		}
	}
	if err := c.FileTransfer.normalize(); err != nil {
		return err
	}
	if err := c.P2P.normalize(); err != nil {
		return err
	}
	return nil
}

// LoadConfig reads agent.yaml and expands ${ENV_VAR} placeholders.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read agent config %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse agent config %s: %w", path, err)
	}
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	return &cfg, nil
}
