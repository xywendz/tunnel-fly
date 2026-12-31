package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// GenerateP2PCertificate creates an ephemeral self-signed ECDSA P-256
// certificate used only for the TLS 1.3 P2P direct channel. Peers authenticate
// each other by pinning the SHA-256 fingerprint exchanged through the
// authenticated server signaling channel, so no CA or hostname is needed.
// It returns the certificate and its lowercase hex SHA-256 fingerprint.
func GenerateP2PCertificate() (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("generate p2p key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("generate p2p serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "tunnel-fly-p2p"},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("create p2p certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("parse p2p certificate: %w", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	return cert, CertFingerprint(der), nil
}

// CertFingerprint returns the lowercase hex SHA-256 fingerprint of a DER cert.
func CertFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// VerifyP2PFingerprint returns a tls.Config VerifyPeerCertificate callback that
// accepts only the exact certificate whose SHA-256 fingerprint was signaled by
// the server. It must be used together with InsecureSkipVerify (client) or
// RequireAnyClientCert (server) so Go invokes this callback after skipping
// default PKI/hostname verification.
func VerifyP2PFingerprint(expectedFP string) func([][]byte, [][]*x509.Certificate) error {
	want, err := hex.DecodeString(strings.TrimSpace(expectedFP))
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if err != nil || len(want) != sha256.Size {
			return errors.New("invalid expected p2p certificate fingerprint")
		}
		if len(rawCerts) == 0 {
			return errors.New("peer presented no p2p certificate")
		}
		sum := sha256.Sum256(rawCerts[0])
		if subtle.ConstantTimeCompare(sum[:], want) != 1 {
			return errors.New("peer p2p certificate fingerprint mismatch")
		}
		return nil
	}
}

// ValidCertFingerprint reports whether s is a lowercase/uppercase 64-char hex
// SHA-256 fingerprint.
func ValidCertFingerprint(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
