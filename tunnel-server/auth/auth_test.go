package auth

import (
	"testing"
	"time"
)

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(h, "correct horse battery staple") {
		t.Fatal("valid password rejected")
	}
	if VerifyPassword(h, "wrong") {
		t.Fatal("wrong password accepted")
	}
}

func TestJWT(t *testing.T) {
	tok, err := SignJWT("secret", Claims{UserID: 5, ClientID: 9, Role: "admin"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	c, err := VerifyJWT("secret", tok)
	if err != nil || c.UserID != 5 || c.ClientID != 9 {
		t.Fatalf("verify failed: %+v %v", c, err)
	}
	if _, err := VerifyJWT("other", tok); err == nil {
		t.Fatal("bad signature accepted")
	}
	expired, _ := SignJWT("secret", Claims{UserID: 5, Expires: time.Now().Add(-time.Hour).Unix()}, time.Second)
	if _, err := VerifyJWT("secret", expired); err == nil {
		t.Fatal("expired token accepted")
	}
}

func TestPortPolicy(t *testing.T) {
	if !PortAllowed("all", "", 22) {
		t.Fatal("all should allow")
	}
	if !PortAllowed("allow", "22,80,8000-9000", 8500) || PortAllowed("allow", "22,80", 443) {
		t.Fatal("allow policy failed")
	}
	if PortAllowed("deny", "22,3389", 22) || !PortAllowed("deny", "22", 80) {
		t.Fatal("deny policy failed")
	}
	if _, err := ParsePorts("100-10"); err == nil {
		t.Fatal("invalid range accepted")
	}
}

func TestEncryptDecryptToken(t *testing.T) {
	enc, err := EncryptToken("pepper-1", "tkn_abcdef0123456789")
	if err != nil {
		t.Fatal(err)
	}
	if enc == "tkn_abcdef0123456789" || len(enc) < 5 || enc[:3] != "v1:" {
		t.Fatalf("unexpected ciphertext: %q", enc)
	}
	got, err := DecryptToken("pepper-1", enc)
	if err != nil || got != "tkn_abcdef0123456789" {
		t.Fatalf("decrypt = %q err=%v", got, err)
	}
	if _, err := DecryptToken("pepper-2", enc); err == nil {
		t.Fatal("wrong pepper accepted")
	}
	if _, err := DecryptToken("pepper-1", "not-a-ciphertext"); err == nil {
		t.Fatal("malformed ciphertext accepted")
	}
}

func TestHashHostTokenScopedByHost(t *testing.T) {
	a := HashHostToken("pepper", "HOST-1111-2222-3333-4444", "tkn_same")
	b := HashHostToken("pepper", "HOST-5555-6666-7777-8888", "tkn_same")
	if a == b {
		t.Fatal("same token on different hosts produced same hash")
	}
	if a != HashHostToken("pepper", "HOST-1111-2222-3333-4444", "tkn_same") {
		t.Fatal("hash not deterministic")
	}
	if a == HashHostToken("pepper", "HOST-1111-2222-3333-4444", "tkn_other") {
		t.Fatal("different tokens produced same hash")
	}
}
