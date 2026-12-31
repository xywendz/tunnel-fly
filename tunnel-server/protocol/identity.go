package protocol

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// NewHostID returns a random host identifier in the canonical
// HOST-XXXX-XXXX-XXXX-XXXX form (64 bits of entropy).
func NewHostID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	h := strings.ToUpper(hex.EncodeToString(b))
	return "HOST-" + h[0:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:16], nil
}

// NormalizeHostID canonicalizes a user/agent supplied host identifier. It
// accepts lowercase input, a missing HOST- prefix and missing/extra dashes.
func NormalizeHostID(raw string) (string, error) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" {
		return "", errors.New("host id is required")
	}
	if strings.HasPrefix(s, "HOST-") {
		s = s[len("HOST-"):]
	}
	s = strings.ReplaceAll(s, "-", "")
	if len(s) != 16 {
		return "", fmt.Errorf("invalid host id %q", raw)
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
			return "", fmt.Errorf("invalid host id %q", raw)
		}
	}
	return "HOST-" + s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16], nil
}

// ValidHostID reports whether raw is a valid host identifier.
func ValidHostID(raw string) bool {
	_, err := NormalizeHostID(raw)
	return err == nil
}

// NewAgentToken returns a random agent pairing token (tkn_ + 32 hex chars,
// 128 bits of entropy).
func NewAgentToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "tkn_" + hex.EncodeToString(b), nil
}

