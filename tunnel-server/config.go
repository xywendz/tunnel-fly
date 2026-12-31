package main

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"tunnel-server/server"
)

// fileConfig mirrors config.yml.example. All keys are optional; omitted values
// keep server.DefaultConfig() defaults.
type fileConfig struct {
	ListenAddr          string   `yaml:"listen"`
	CertFile            string   `yaml:"cert_file"`
	KeyFile             string   `yaml:"key_file"`
	PublicHost          string   `yaml:"public_host"`
	DBPath              string   `yaml:"db_path"`
	PortStart           int      `yaml:"port_start"`
	PortEnd             int      `yaml:"port_end"`
	HeartbeatInterval   string   `yaml:"heartbeat_interval"`
	MaxStreamsPerClient int      `yaml:"max_streams_per_client"`
	AdminUser           string   `yaml:"admin_user"`
	AdminPassword       string   `yaml:"admin_password"`
	JWTSecret           string   `yaml:"jwt_secret"`
	WebDir              string   `yaml:"web_dir"`
	CORSOrigins         []string `yaml:"cors_origins"`
	P2P                 struct {
		Enabled       *bool  `yaml:"enabled"`
		SessionTTL    string `yaml:"session_ttl"`
		MaxCandidates int    `yaml:"max_candidates"`
	} `yaml:"p2p"`
}

// LoadConfigFile parses config.yml and merges it over defaults.
// os.ErrNotExist is returned when the path does not exist.
func LoadConfigFile(path string) (server.Config, error) {
	cfg := server.DefaultConfig()
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	var f fileConfig
	if err := yaml.Unmarshal(b, &f); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}
	if f.ListenAddr != "" {
		cfg.ListenAddr = f.ListenAddr
	}
	if f.CertFile != "" {
		cfg.CertFile = f.CertFile
	}
	if f.KeyFile != "" {
		cfg.KeyFile = f.KeyFile
	}
	if f.PublicHost != "" {
		cfg.PublicHost = f.PublicHost
	}
	if f.DBPath != "" {
		cfg.DBPath = f.DBPath
	}
	if f.PortStart > 0 {
		cfg.PortStart = f.PortStart
	}
	if f.PortEnd > 0 {
		cfg.PortEnd = f.PortEnd
	}
	if f.HeartbeatInterval != "" {
		if d, err := time.ParseDuration(f.HeartbeatInterval); err == nil {
			cfg.HeartbeatInterval = d
		} else {
			return cfg, fmt.Errorf("invalid heartbeat_interval %q: %w", f.HeartbeatInterval, err)
		}
	}
	if f.MaxStreamsPerClient > 0 {
		cfg.MaxStreamsPerClient = f.MaxStreamsPerClient
	}
	if f.AdminUser != "" {
		cfg.AdminUser = f.AdminUser
	}
	if f.AdminPassword != "" {
		cfg.AdminPassword = f.AdminPassword
	}
	if f.JWTSecret != "" {
		cfg.JWTSecret = f.JWTSecret
	}
	if f.WebDir != "" {
		cfg.WebDir = f.WebDir
	}
	if len(f.CORSOrigins) > 0 {
		cfg.CORSOrigins = f.CORSOrigins
	}
	if f.P2P.Enabled != nil {
		cfg.P2PEnabled = *f.P2P.Enabled
	}
	if f.P2P.SessionTTL != "" {
		d, err := time.ParseDuration(f.P2P.SessionTTL)
		if err != nil || d <= 0 {
			return cfg, fmt.Errorf("invalid p2p.session_ttl %q", f.P2P.SessionTTL)
		}
		cfg.P2PSessionTTL = d
	}
	if f.P2P.MaxCandidates > 0 {
		if f.P2P.MaxCandidates > 32 {
			f.P2P.MaxCandidates = 32
		}
		cfg.P2PMaxCandidates = f.P2P.MaxCandidates
	}
	return cfg, nil
}
