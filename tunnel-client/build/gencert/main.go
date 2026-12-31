// Command gencert generates the build-time CA and server TLS certificate used
// by tunnel-server and embedded into tunnel-client. Run from tunnel-client as
// `go run ./build/gencert` (or from CI/build scripts before compiling).
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func main() {
	root := flag.String("root", "..", "repository root directory")
	publicHost := flag.String("public-host", os.Getenv("TUNNEL_PUBLIC_HOST"), "additional DNS name or IP for the server certificate")
	force := flag.Bool("force", false, "regenerate even if valid certificates already exist")
	flag.Parse()

	clientCAPath := filepath.Join(*root, "tunnel-client", "internal", "transport", "certs", "ca.crt")
	serverCertPath := filepath.Join(*root, "tunnel-server", "certs", "server.crt")
	serverKeyPath := filepath.Join(*root, "tunnel-server", "certs", "server.key")
	if !*force && existingCertValid(clientCAPath, serverCertPath, serverKeyPath) {
		b, _ := os.ReadFile(clientCAPath)
		fp := sha256.Sum256(b)
		fmt.Printf("gencert: using existing build-time CA (sha256=%s); pass -force to rotate\n", hex.EncodeToString(fp[:8]))
		return
	}

	caCertPEM, serverCertPEM, serverKeyPEM, err := generate(*publicHost)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gencert:", err)
		os.Exit(1)
	}
	files := []struct {
		rel  string
		data []byte
	}{
		{"tunnel-client/internal/transport/certs/ca.crt", caCertPEM},
		{"tunnel-server/certs/ca.crt", caCertPEM},
		{"tunnel-server/certs/server.crt", serverCertPEM},
		{"tunnel-server/certs/server.key", serverKeyPEM},
	}
	for _, f := range files {
		p := filepath.Join(*root, filepath.FromSlash(f.rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			fmt.Fprintln(os.Stderr, "gencert:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(p, f.data, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "gencert:", err)
			os.Exit(1)
		}
	}
	fp := sha256.Sum256(caCertPEM)
	fmt.Printf("gencert: generated build-time CA (sha256=%s) and server certificate\n", hex.EncodeToString(fp[:8]))
}

func existingCertValid(caPath, certPath, keyPath string) bool {
	for _, p := range []string{caPath, certPath, keyPath} {
		if _, err := os.Stat(p); err != nil {
			return false
		}
	}
	b, err := os.ReadFile(caPath)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return false
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA || time.Now().After(ca.NotAfter) || time.Now().Before(ca.NotBefore) {
		return false
	}
	return true
}

func generate(publicHost string) (caCertPEM, serverCertPEM, serverKeyPEM []byte, err error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "TunnelFly Build CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, nil, err
	}
	caCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	srvSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, nil, err
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          srvSerial,
		Subject:               pkix.Name{CommonName: "tunnel-fly-server"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if publicHost != "" {
		if ip := net.ParseIP(publicHost); ip != nil {
			srvTmpl.IPAddresses = append(srvTmpl.IPAddresses, ip)
		} else {
			srvTmpl.DNSNames = append(srvTmpl.DNSNames, publicHost)
		}
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		return nil, nil, nil, err
	}
	serverCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	serverKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return caCertPEM, serverCertPEM, serverKeyPEM, nil
}
