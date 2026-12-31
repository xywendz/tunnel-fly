package visitor

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	"tunnel-client/internal/protocol"
	"tunnel-client/internal/transport"
)

func TestSanitizeVisitorEndpoints(t *testing.T) {
	in := []string{
		"192.168.1.10:50000",
		"192.168.1.10:50000",
		"0.0.0.0:50000",
		"224.0.0.1:50000",
		"192.168.1.10:0",
		"not-an-endpoint",
		"127.0.0.1:50001",
	}
	got := sanitizeVisitorEndpoints(in)
	if len(got) != 2 || got[0] != "192.168.1.10:50000" || got[1] != "127.0.0.1:50001" {
		t.Fatalf("sanitizeVisitorEndpoints = %v", got)
	}
}

func TestP2PEligibilityAndCooldown(t *testing.T) {
	cfg := &Config{}
	if err := cfg.P2P.normalize(); err != nil {
		t.Fatal(err)
	}
	e := &Engine{cfg: cfg}
	now := time.Now()
	if !e.p2pEligible(now) {
		t.Fatal("P2P should be eligible by default")
	}
	e.markP2PFailure(now)
	if e.p2pEligible(now.Add(time.Second)) {
		t.Fatal("P2P should be in cooldown after failure")
	}
	if !e.p2pEligible(now.Add(cfg.P2P.FailureCooldown + time.Second)) {
		t.Fatal("P2P should be eligible again after cooldown")
	}
	e.markP2PFailure(now)
	e.resetP2PFailure()
	if !e.p2pEligible(now.Add(time.Second)) {
		t.Fatal("reconnect reset should clear cooldown")
	}
	disabled := false
	cfg.P2P.Enabled = &disabled
	if e.p2pEligible(now) {
		t.Fatal("disabled P2P must not be eligible")
	}
}

func TestDialP2PCandidateFingerprintAndHandshake(t *testing.T) {
	agentCert, agentFP, err := transport.GenerateP2PCertificate()
	if err != nil {
		t.Fatal(err)
	}
	_, wrongFP, err := transport.GenerateP2PCertificate()
	if err != nil {
		t.Fatal(err)
	}
	visitorCert, visitorFP, err := transport.GenerateP2PCertificate()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	sessionID := strings.Repeat("ab", 16)
	serverDone := make(chan error, 4)
	go func() {
		for i := 0; i < 3; i++ {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				cfg := &tls.Config{
					Certificates:          []tls.Certificate{agentCert},
					MinVersion:            tls.VersionTLS13,
					NextProtos:            []string{protocol.P2PALPN},
					ClientAuth:            tls.RequireAnyClientCert,
					InsecureSkipVerify:    true,
					VerifyPeerCertificate: transport.VerifyP2PFingerprint(visitorFP),
				}
				tc := tls.Server(raw, cfg)
				if err := tc.Handshake(); err != nil {
					serverDone <- err
					return
				}
				msg, err := protocol.ReadMessage(tc)
				if err != nil {
					serverDone <- err
					return
				}
				if msg.Type == "P2P_BIND" && msg.P2PSessionID == sessionID && msg.P2PTicket == "ticket-1" {
					_ = protocol.WriteMessage(tc, protocol.Message{Type: "P2P_BIND_ACK", Code: 0, P2PSessionID: sessionID})
					serverDone <- nil
					return
				}
				_ = protocol.WriteMessage(tc, protocol.Message{Type: "P2P_BIND_ACK", Code: protocol.ErrP2PHandshake})
				serverDone <- nil
			}(raw)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	info := p2pResponseInfo{SessionID: sessionID, Ticket: "ticket-1", AgentFP: agentFP}

	// 1) Matching fingerprint + valid bind succeeds.
	conn, err := dialP2PCandidate(ctx, ln.Addr().String(), info, visitorCert)
	if err != nil {
		t.Fatalf("valid p2p handshake failed: %v", err)
	}
	_ = conn.Close()
	if err := <-serverDone; err != nil {
		t.Fatalf("server side handshake error: %v", err)
	}

	// 2) Mismatched agent fingerprint fails during TLS verification.
	bad := info
	bad.AgentFP = wrongFP
	if conn, err := dialP2PCandidate(ctx, ln.Addr().String(), bad, visitorCert); err == nil {
		_ = conn.Close()
		t.Fatal("mismatched agent fingerprint must be rejected")
	}
	if err := <-serverDone; err == nil {
		t.Fatal("expected server side TLS handshake to fail as well")
	}

	// 3) Wrong ticket is rejected by the bind ack.
	badTicket := info
	badTicket.Ticket = "wrong-ticket"
	if conn, err := dialP2PCandidate(ctx, ln.Addr().String(), badTicket, visitorCert); err == nil {
		_ = conn.Close()
		t.Fatal("wrong ticket must be rejected")
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("unexpected server error on wrong ticket: %v", err)
	}
}

func TestDialP2PCandidatesAggregatesErrors(t *testing.T) {
	closedAddr := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		return addr
	}
	e := &Engine{cfg: &Config{}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	info := p2pResponseInfo{
		SessionID: "s", Ticket: "t", AgentFP: strings.Repeat("a", 64),
		Endpoints: []string{closedAddr(), closedAddr()},
	}
	conn, err := e.dialP2PCandidates(ctx, info)
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil {
		t.Fatal("expected dial failure")
	}
	for _, ep := range info.Endpoints {
		if !strings.Contains(err.Error(), ep) {
			t.Fatalf("aggregated error %q does not mention candidate %s", err, ep)
		}
	}
}
