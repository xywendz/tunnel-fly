// Package auth implements Argon2id password hashing, HS256 JWT sessions and token hashing.
package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime    = 1
	argonMemory  = 64 * 1024 // 64 MiB, OWASP minimum
	argonThreads = 1
	argonKeyLen  = 32
	argonSaltLen = 16
)

// HashPassword returns an Argon2id encoded string: $argon2id$v=19$m=65536,t=1,p=1$<salt>$<hash>.
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

func VerifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	var memory, timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &timeCost, &threads); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, timeCost, memory, threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// NewToken returns a high-entropy pairing token (tkn_ + 32 random bytes hex).
func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "tkn_" + hex.EncodeToString(b), nil
}

// HashToken binds a high-entropy token to the server pepper with HMAC-SHA256.
func HashToken(pepper, token string) string {
	mac := hmac.New(sha256.New, []byte(pepper))
	_, _ = mac.Write([]byte(token))
	return hex.EncodeToString(mac.Sum(nil))
}

// HashHostToken scopes a token to a host identifier so the same token string
// may be reused by different controlled ends without colliding.
func HashHostToken(pepper, hostID, token string) string {
	mac := hmac.New(sha256.New, []byte(pepper))
	_, _ = mac.Write([]byte(hostID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(token))
	return hex.EncodeToString(mac.Sum(nil))
}

const tokenEncPrefix = "v1:"

func tokenEncKey(pepper string) []byte {
	sum := sha256.Sum256([]byte("tunnel-fly/token-enc/v1:" + pepper))
	return sum[:]
}

// EncryptToken encrypts a pairing token with AES-256-GCM using a key derived
// from the server pepper so administrators can view it later. The result is
// "v1:" + base64(nonce || ciphertext).
func EncryptToken(pepper, token string) (string, error) {
	block, err := aes.NewCipher(tokenEncKey(pepper))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, []byte(token), nil)
	return tokenEncPrefix + base64.RawStdEncoding.EncodeToString(append(nonce, sealed...)), nil
}

// DecryptToken reverses EncryptToken.
func DecryptToken(pepper, enc string) (string, error) {
	if !strings.HasPrefix(enc, tokenEncPrefix) {
		return "", errors.New("unsupported token ciphertext")
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(enc, tokenEncPrefix))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(tokenEncKey(pepper))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("token ciphertext too short")
	}
	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func NewPepper() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Claims is the subset of JWT claims used by agents and visitors.
type Claims struct {
	UserID   int64  `json:"uid"`
	ClientID uint32 `json:"cid,omitempty"`
	TokenID  int64  `json:"tid,omitempty"`
	Role     string `json:"role,omitempty"`
	Subject  string `json:"sub"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

func SignJWT(secret string, c Claims, ttl time.Duration) (string, error) {
	now := time.Now().Unix()
	if c.IssuedAt == 0 {
		c.IssuedAt = now
	}
	if c.Expires == 0 {
		c.Expires = now + int64(ttl.Seconds())
	}
	header, err := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	unsigned := enc.EncodeToString(header) + "." + enc.EncodeToString(payload)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(unsigned))
	return unsigned + "." + enc.EncodeToString(mac.Sum(nil)), nil
}

func VerifyJWT(secret, raw string) (Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Claims{}, errors.New("malformed JWT")
	}
	enc := base64.RawURLEncoding
	header, err := enc.DecodeString(parts[0])
	if err != nil {
		return Claims{}, err
	}
	var h struct{ Alg string }
	if err := json.Unmarshal(header, &h); err != nil || h.Alg != "HS256" {
		return Claims{}, errors.New("unsupported JWT algorithm")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
	sig, err := enc.DecodeString(parts[2])
	if err != nil || subtle.ConstantTimeCompare(mac.Sum(nil), sig) != 1 {
		return Claims{}, errors.New("invalid JWT signature")
	}
	payload, err := enc.DecodeString(parts[1])
	if err != nil {
		return Claims{}, err
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return Claims{}, err
	}
	if c.Expires < time.Now().Unix() {
		return Claims{}, errors.New("JWT expired")
	}
	return c, nil
}

// ParseBearer extracts a bearer token from an Authorization header.
func ParseBearer(header string) (string, error) {
	fields := strings.Fields(header)
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || fields[1] == "" {
		return "", errors.New("missing bearer token")
	}
	return fields[1], nil
}

// ParsePorts parses "22,80,8000-9000" into a bounded port set.
func ParsePorts(spec string) (map[int]bool, error) {
	result := make(map[int]bool)
	if strings.TrimSpace(spec) == "" {
		return result, nil
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			lo, err := strconv.Atoi(strings.TrimSpace(bounds[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			hi, err := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			if lo < 1 || hi > 65535 || lo > hi || hi-lo > 65534 {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			for p := lo; p <= hi; p++ {
				result[p] = true
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q", part)
			}
			result[p] = true
		}
	}
	return result, nil
}

// PortAllowed evaluates all/allow/deny port policy.
func PortAllowed(policy, ports string, port int) bool {
	set, err := ParsePorts(ports)
	if err != nil {
		return false
	}
	switch policy {
	case "all":
		return true
	case "allow":
		return set[port]
	case "deny":
		return !set[port]
	default:
		return false
	}
}
