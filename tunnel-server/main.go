// Command tunnel-server is the Tunnel Fly gateway and REST/WSS backend.
// All configuration is read from config.yml (see config.yml.example).
// Web Admin UI lives in the separate tunnel-admin project.
package main

import (
	_ "embed"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"tunnel-server/server"
)

// Build-time generated CA-signed server certificate. Generated together with
// the CA embedded in tunnel-client by `go run ./build/gencert`, so the client
// verifies the server without any CA configuration.
//
//go:embed certs/server.crt
var embeddedServerCert []byte

//go:embed certs/server.key
var embeddedServerKey []byte

func main() {
	configPath := flag.String("config", "config.yml", "path to config.yml")
	flag.Parse()
	explicitConfig := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			explicitConfig = true
		}
	})

	cfg := server.DefaultConfig()
	if _, err := os.Stat(*configPath); err == nil {
		var err error
		cfg, err = LoadConfigFile(*configPath)
		if err != nil {
			slog.Error("load config failed", "path", *configPath, "err", err)
			os.Exit(1)
		}
		slog.Info("loaded config file", "path", *configPath)
	} else if explicitConfig {
		slog.Error("config file not found", "path", *configPath)
		os.Exit(1)
	} else {
		slog.Warn("config.yml not found, using built-in defaults", "path", *configPath)
	}

	if cfg.CertFile == "" && cfg.KeyFile == "" {
		dir := filepath.Join(filepath.Dir(cfg.DBPath), "certs")
		cfg.CertFile = filepath.Join(dir, "server.crt")
		cfg.KeyFile = filepath.Join(dir, "server.key")
		if err := writeEmbeddedCert(cfg.CertFile, cfg.KeyFile); err != nil {
			slog.Error("write embedded certificate failed", "err", err)
			os.Exit(1)
		}
	} else {
		if cfg.CertFile == "" || cfg.KeyFile == "" {
			slog.Error("both cert_file and key_file must be provided")
			os.Exit(1)
		}
		// Generate a self-signed certificate when either configured file is missing.
		if err := ensureCert(cfg.CertFile, cfg.KeyFile, cfg.PublicHost); err != nil {
			slog.Error("generate self-signed certificate failed", "err", err)
			os.Exit(1)
		}
	}

	s, err := server.New(cfg)
	if err != nil {
		slog.Error("init server failed", "err", err)
		os.Exit(1)
	}
	go func() {
		if err := s.Start(); err != nil {
			slog.Error("server stopped", "err", err)
		}
	}()
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
	_ = s.Close()
}

// writeEmbeddedCert installs the build-time certificate next to the database
// so server.New can load it via the existing cert_file/key_file path. Overwriting
// keeps the server in sync with the CA embedded in clients built at the same time.
func writeEmbeddedCert(certFile, keyFile string) error {
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(certFile, embeddedServerCert, 0o600); err != nil {
		return err
	}
	return os.WriteFile(keyFile, embeddedServerKey, 0o600)
}

// ensureCert installs the build-time CA-signed certificate when configured
// cert/key files are missing. Generating an unrelated self-signed certificate
// here would break the embedded-CA trust model used by all clients.
func ensureCert(certFile, keyFile, publicHost string) error {
	if _, err := os.Stat(certFile); err == nil {
		if _, err := os.Stat(keyFile); err == nil {
			return nil
		}
	}
	if err := writeEmbeddedCert(certFile, keyFile); err != nil {
		return err
	}
	slog.Info("installed build-time TLS certificate", "cert", certFile, "public_host", publicHost)
	return nil
}
