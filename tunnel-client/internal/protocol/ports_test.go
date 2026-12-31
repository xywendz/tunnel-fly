package protocol

import "testing"

func TestParsePortsAndPolicy(t *testing.T) {
	set, err := ParsePorts("22,80,8000-8002")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []int{22, 80, 8000, 8001, 8002} {
		if !set[p] {
			t.Fatalf("expected port %d in set", p)
		}
	}
	if set[8003] || set[443] {
		t.Fatal("unexpected port in set")
	}
	if !PortAllowed("all", "", 12345) {
		t.Fatal("all policy should allow any port")
	}
	if !PortAllowed("allow", "22,80-90", 85) || PortAllowed("allow", "22,80-90", 443) {
		t.Fatal("allow policy mismatch")
	}
	if PortAllowed("deny", "22", 22) || !PortAllowed("deny", "22", 80) {
		t.Fatal("deny policy mismatch")
	}
	if _, err := ParsePorts("70000"); err == nil {
		t.Fatal("expected error for invalid port")
	}
}
