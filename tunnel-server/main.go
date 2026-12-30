// Command tunnel-server is the Tunnel Fly gateway and REST/WSS backend.
// All configuration is read from config.yml (see config.yml.example).
// Web Admin UI lives in the separate tunnel-admin project.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/pem"
	"flag"
	"log/slog"
	"math/big"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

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

// ensureCert creates a self-signed TLS 1.3 certificate when none is mounted.
func ensureCert(certFile, keyFile, publicHost string) error {
	if _, err := os.Stat(certFile); err == nil {
		if _, err := os.Stat(keyFile); err == nil {
			return nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "tunnel-fly-server"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	if publicHost != "" {
		if ip := net.ParseIP(publicHost); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, publicHost)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	slog.Warn("generated self-signed TLS certificate", "cert", certFile, "note", "custom certificate is not signed by the CA embedded in clients")
	return nil
}
