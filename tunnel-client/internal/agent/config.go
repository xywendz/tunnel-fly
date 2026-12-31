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
	Auth struct {
		Username string `yaml:"username"`
		Password string `yaml:"password"`
		Token    string `yaml:"token"`
	} `yaml:"auth"`
	Client struct {
		Name              string        `yaml:"name"`
		HeartbeatInterval time.Duration `yaml:"heartbeat_interval"`
		ReconnectMin      time.Duration `yaml:"reconnect_min"`
		ReconnectMax      time.Duration `yaml:"reconnect_max"`
	} `yaml:"client"`
	Services []protocol.Service `yaml:"services"`
	Routes   []protocol.Route   `yaml:"routes"`
	Logging  struct {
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
	c.Auth.Username = strings.TrimSpace(expandEnv(c.Auth.Username))
	c.Auth.Password = expandEnv(c.Auth.Password)
	c.Auth.Token = strings.TrimSpace(expandEnv(c.Auth.Token))
	c.Client.Name = strings.TrimSpace(expandEnv(c.Client.Name))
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
		c.Client.ReconnectMax = 120 * time.Second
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
