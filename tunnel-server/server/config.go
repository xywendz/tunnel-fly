package server

import "time"

type Config struct {
	ListenAddr          string
	CertFile            string
	KeyFile             string
	DBPath              string
	PublicHost          string
	PortStart           int
	PortEnd             int
	HeartbeatInterval   time.Duration
	MaxStreamsPerClient int
	AdminUser           string
	AdminPassword       string
	JWTSecret           string // optional; auto-generated and persisted if empty
	WebDir              string // optional static directory for tunnel-admin/dist
	CORSOrigins         []string
	// P2P direct-connect signaling (phase 1: file transfer only).
	P2PEnabled       bool
	P2PSessionTTL    time.Duration
	P2PMaxCandidates int
}

func DefaultConfig() Config {
	return Config{
		ListenAddr:          "0.0.0.0:443",
		DBPath:              "data/tunnel-server.db",
		PortStart:           10000,
		PortEnd:             60000,
		HeartbeatInterval:   15 * time.Second,
		MaxStreamsPerClient: 10000,
		AdminUser:           "admin",
		AdminPassword:       "", // generated once and printed on first boot if empty
		P2PEnabled:          true,
		P2PSessionTTL:       60 * time.Second,
		P2PMaxCandidates:    8,
	}
}
