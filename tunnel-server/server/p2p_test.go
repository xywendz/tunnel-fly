package server

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"tunnel-server/protocol"
)

func TestSanitizeEndpoints(t *testing.T) {
	in := []string{
		"192.168.1.10:50000",
		"192.168.1.10:50000",
		"0.0.0.0:50000",
		"224.0.0.1:50000",
		"192.168.1.10:0",
		"[::ffff:10.0.0.5]:60000",
		"bad",
	}
	got := sanitizeEndpoints(in, 8)
	if len(got) != 2 || got[0] != "192.168.1.10:50000" || got[1] != "10.0.0.5:60000" {
		t.Fatalf("sanitizeEndpoints = %v", got)
	}
	// Respects max limit.
	many := []string{"10.0.0.1:1", "10.0.0.2:1", "10.0.0.3:1"}
	if got := sanitizeEndpoints(many, 2); len(got) != 2 {
		t.Fatalf("max limit not applied: %v", got)
	}
}

func TestBuildP2PCandidatesAddsObservedPublicIP(t *testing.T) {
	s := &Server{cfg: Config{P2PMaxCandidates: 8}, logger: discardLogger()}
	as := &AgentSession{RemoteIP: "203.0.113.5"}
	as.setP2PRegistration([]string{"192.168.1.10:50000", "127.0.0.1:50000"}, strings.Repeat("a", 64), 1)
	got := s.buildP2PCandidates(as)
	want := map[string]bool{
		"192.168.1.10:50000": true,
		"127.0.0.1:50000":    true,
		"203.0.113.5:50000":  true,
	}
	if len(got) != len(want) {
		t.Fatalf("candidates = %v", got)
	}
	for _, ep := range got {
		if !want[ep] {
			t.Fatalf("unexpected candidate %q in %v", ep, got)
		}
	}
}

func TestBuildP2PCandidatesReservesSlotForObservedPublicIP(t *testing.T) {
	s := &Server{cfg: Config{P2PMaxCandidates: 8}, logger: discardLogger()}
	as := &AgentSession{RemoteIP: "120.204.171.15"}
	registered := []string{
		"192.168.1.118:35387", "172.17.0.1:35387", "172.19.0.1:35387",
		"172.20.0.1:35387", "172.18.0.1:35387", "172.10.1.2:35387",
		"172.21.0.1:35387", "127.0.0.1:35387",
	}
	as.setP2PRegistration(registered, strings.Repeat("a", 64), 1)
	got := s.buildP2PCandidates(as)
	if len(got) != 8 {
		t.Fatalf("candidates len = %d: %v", len(got), got)
	}
	if got[0] != "120.204.171.15:35387" {
		t.Fatalf("observed public candidate not prioritized: %v", got)
	}
	for _, ep := range got {
		if ep == "120.204.171.15:35387" {
			return
		}
	}
	t.Fatalf("observed public candidate missing: %v", got)
}

func TestP2PAckWaiterDelivery(t *testing.T) {
	as := &AgentSession{}
	ch := make(chan protocol.Message, 1)
	as.addP2PAckWaiter("sess", ch)
	as.deliverP2PAck(protocol.Message{Type: "P2P_PREPARE_ACK", P2PSessionID: "sess", Code: 0})
	select {
	case msg := <-ch:
		if msg.P2PSessionID != "sess" || msg.Code != 0 {
			t.Fatalf("unexpected ack: %+v", msg)
		}
	case <-time.After(time.Second):
		t.Fatal("ack was not delivered")
	}
	// Non-blocking delivery: a second ack for a full channel must not block.
	as.deliverP2PAck(protocol.Message{Type: "P2P_PREPARE_ACK", P2PSessionID: "sess"})
	as.removeP2PAckWaiter("sess")
	as.deliverP2PAck(protocol.Message{Type: "P2P_PREPARE_ACK", P2PSessionID: "sess"})
}

func TestP2PSessionTrackingAndCleanup(t *testing.T) {
	s := &Server{cfg: Config{P2PSessionTTL: time.Minute}, p2pSessions: make(map[string]*p2pSession), logger: discardLogger()}
	now := time.Now()
	s.p2pSessions["s1"] = &p2pSession{ID: "s1", ClientID: 1, CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
	s.p2pSessions["old"] = &p2pSession{ID: "old", ClientID: 1, CreatedAt: now.Add(-2 * p2pPendingAuditTTL), ExpiresAt: now.Add(-2 * p2pPendingAuditTTL)}
	s.p2pMu.Lock()
	if n := s.pendingP2PCountLocked(1, now); n != 1 {
		s.p2pMu.Unlock()
		t.Fatalf("pending count = %d, want 1", n)
	}
	s.cleanupP2PSessionsLocked(now)
	_, oldExists := s.p2pSessions["old"]
	_, s1Exists := s.p2pSessions["s1"]
	s.p2pMu.Unlock()
	if oldExists || !s1Exists {
		t.Fatalf("cleanup result: old=%v s1=%v", oldExists, s1Exists)
	}
}

func TestHandleP2PRegisterValidation(t *testing.T) {
	s := &Server{cfg: Config{P2PEnabled: true}, logger: discardLogger()}
	as := &AgentSession{ClientID: 7}
	// Invalid fingerprint / no valid endpoints are ignored.
	s.handleP2PRegister(as, protocol.Message{Type: "P2P_REGISTER", P2PVersion: 1, P2PCertFP: "zz", P2PEndpoints: []string{"10.0.0.1:1"}})
	if eps, fp, _ := as.p2pRegistration(); len(eps) != 0 || fp != "" {
		t.Fatal("invalid registration should be ignored")
	}
	s.handleP2PRegister(as, protocol.Message{Type: "P2P_REGISTER", P2PVersion: 1, P2PCertFP: strings.Repeat("A", 64), P2PEndpoints: []string{"0.0.0.0:0"}})
	if eps, fp, _ := as.p2pRegistration(); len(eps) != 0 || fp != "" {
		t.Fatal("registration without valid endpoint should be ignored")
	}
	s.handleP2PRegister(as, protocol.Message{
		Type: "P2P_REGISTER", P2PVersion: 1,
		P2PCertFP:    strings.Repeat("A", 64),
		P2PEndpoints: []string{"192.168.1.20:50000"},
	})
	eps, fp, ver := as.p2pRegistration()
	if len(eps) != 1 || eps[0] != "192.168.1.20:50000" || fp != strings.ToLower(strings.Repeat("A", 64)) || ver != 1 {
		t.Fatalf("registration not stored: eps=%v fp=%q ver=%d", eps, fp, ver)
	}
	// Server-side disabled P2P ignores registrations.
	s.cfg.P2PEnabled = false
	as.setP2PRegistration(nil, "", 0)
	s.handleP2PRegister(as, protocol.Message{
		Type: "P2P_REGISTER", P2PVersion: 1,
		P2PCertFP: strings.Repeat("A", 64), P2PEndpoints: []string{"10.0.0.1:1"},
	})
	if eps, fp, _ := as.p2pRegistration(); len(eps) != 0 || fp != "" {
		t.Fatal("registration must be ignored when server p2p is disabled")
	}
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
