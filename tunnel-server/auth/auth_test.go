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
