package server

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"tunnel-server/acl"
	"tunnel-server/protocol"
	"tunnel-server/store"
)

const (
	p2pMaxPendingPerAgent    = 32
	p2pPendingAuditTTL       = 24 * time.Hour
	p2pPrepareAckTimeout     = 2 * time.Second
	p2pMaxRegisteredEndpoint = 16
)

// p2pSession tracks one server-issued direct-connect authorization. It binds
// the visitor's and agent's ephemeral TLS certificate fingerprints to a
// single-use ticket and expires shortly after issuance; the entry is retained
// for a while afterwards so the async P2P_RESULT report can be audited.
type p2pSession struct {
	ID               string
	ClientID         uint32
	UserID           int64
	VisitorSessionID string
	Purpose          string
	AgentCertFP      string
	VisitorCertFP    string
	Ticket           string
	CreatedAt        time.Time
	ExpiresAt        time.Time
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (as *AgentSession) setControl(cc *controlConn) {
	as.ctrlMu.Lock()
	as.ctrl = cc
	as.ctrlMu.Unlock()
}

func (as *AgentSession) controlConn() *controlConn {
	as.ctrlMu.Lock()
	defer as.ctrlMu.Unlock()
	return as.ctrl
}

func (as *AgentSession) setP2PRegistration(endpoints []string, certFP string, version int) {
	as.p2pMu.Lock()
	as.p2pEndpoints = append([]string(nil), endpoints...)
	as.p2pCertFP = certFP
	as.p2pVersion = version
	as.p2pMu.Unlock()
}

func (as *AgentSession) p2pRegistration() ([]string, string, int) {
	as.p2pMu.Lock()
	defer as.p2pMu.Unlock()
	return append([]string(nil), as.p2pEndpoints...), as.p2pCertFP, as.p2pVersion
}

func (as *AgentSession) addP2PAckWaiter(sessionID string, ch chan protocol.Message) {
	as.p2pMu.Lock()
	if as.p2pAckWaiters == nil {
		as.p2pAckWaiters = make(map[string]chan protocol.Message)
	}
	as.p2pAckWaiters[sessionID] = ch
	as.p2pMu.Unlock()
}

func (as *AgentSession) removeP2PAckWaiter(sessionID string) {
	as.p2pMu.Lock()
	delete(as.p2pAckWaiters, sessionID)
	as.p2pMu.Unlock()
}

func (as *AgentSession) deliverP2PAck(msg protocol.Message) {
	as.p2pMu.Lock()
	ch := as.p2pAckWaiters[msg.P2PSessionID]
	as.p2pMu.Unlock()
	if ch != nil {
		select {
		case ch <- msg:
		default:
		}
	}
}

// sanitizeEndpoints validates, normalizes and deduplicates IP:port candidates.
func sanitizeEndpoints(list []string, max int) []string {
	if max <= 0 {
		max = protocol.P2PMaxCandidates
	}
	seen := make(map[string]struct{}, len(list))
	out := make([]string, 0, len(list))
	for _, raw := range list {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		ap, err := netip.ParseAddrPort(raw)
		if err != nil || ap.Port() == 0 {
			continue
		}
		addr := ap.Addr().Unmap()
		if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
			continue
		}
		canon := netip.AddrPortFrom(addr, ap.Port()).String()
		if _, ok := seen[canon]; ok {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
		if len(out) >= max {
			break
		}
	}
	return out
}

func (s *Server) handleP2PRegister(as *AgentSession, msg protocol.Message) {
	if !s.cfg.P2PEnabled {
		s.logger.Debug("ignore P2P_REGISTER: p2p disabled on server", "client_id", as.ClientID)
		return
	}
	if msg.P2PVersion != 0 && msg.P2PVersion != protocol.P2PProtocolVersion {
		s.logger.Warn("ignore P2P_REGISTER: unsupported version", "client_id", as.ClientID, "version", msg.P2PVersion)
		return
	}
	fp := strings.ToLower(strings.TrimSpace(msg.P2PCertFP))
	if len(fp) != 64 || !isHexString(fp) {
		s.logger.Warn("ignore P2P_REGISTER: invalid cert fingerprint", "client_id", as.ClientID)
		return
	}
	endpoints := sanitizeEndpoints(msg.P2PEndpoints, p2pMaxRegisteredEndpoint)
	if len(endpoints) == 0 {
		s.logger.Warn("ignore P2P_REGISTER: no valid endpoints", "client_id", as.ClientID)
		return
	}
	version := msg.P2PVersion
	if version == 0 {
		version = protocol.P2PProtocolVersion
	}
	as.setP2PRegistration(endpoints, fp, version)
	s.logger.Info("agent registered p2p endpoints", "client_id", as.ClientID, "endpoints", endpoints, "version", version)
}

func isHexString(s string) bool {
	if len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// buildP2PCandidates combines the agent-declared endpoints with a best-effort
// public candidate derived from the agent's observed WSS source IP and each
// declared listen port (useful for public hosts and 1:1 NAT). Public
// candidates are added first so that hosts with many virtual interfaces
// (Docker bridges, VPNs, ...) cannot fill the candidate budget and push out
// the only remotely reachable endpoint.
func (s *Server) buildP2PCandidates(as *AgentSession) []string {
	registered, _, _ := as.p2pRegistration()
	max := s.cfg.P2PMaxCandidates
	if max <= 0 {
		max = protocol.P2PMaxCandidates
	}
	out := make([]string, 0, max)
	seen := make(map[string]struct{}, max)
	add := func(ep string) {
		if ep == "" {
			return
		}
		if _, ok := seen[ep]; ok || len(out) >= max {
			return
		}
		seen[ep] = struct{}{}
		out = append(out, ep)
	}
	var ports []uint16
	portSeen := make(map[uint16]struct{})
	for _, ep := range registered {
		ap, err := netip.ParseAddrPort(ep)
		if err != nil {
			continue
		}
		if _, ok := portSeen[ap.Port()]; ok {
			continue
		}
		portSeen[ap.Port()] = struct{}{}
		ports = append(ports, ap.Port())
	}
	if pub, err := netip.ParseAddr(strings.TrimSpace(as.RemoteIP)); err == nil {
		pub = pub.Unmap()
		if pub.IsValid() && !pub.IsUnspecified() && !pub.IsMulticast() {
			for _, port := range ports {
				add(netip.AddrPortFrom(pub, port).String())
			}
		}
	}
	for _, ep := range registered {
		if len(out) >= max {
			break
		}
		add(ep)
	}
	return out
}

func (s *Server) cleanupP2PSessionsLocked(now time.Time) {
	for id, ps := range s.p2pSessions {
		if now.Sub(ps.CreatedAt) > p2pPendingAuditTTL {
			delete(s.p2pSessions, id)
		}
	}
}

func (s *Server) pendingP2PCountLocked(clientID uint32, now time.Time) int {
	n := 0
	for _, ps := range s.p2pSessions {
		if ps.ClientID == clientID && now.Before(ps.ExpiresAt) {
			n++
		}
	}
	return n
}

func (s *Server) handleP2PRequest(vs *VisitorSession, msg protocol.Message) {
	reply := func(code uint32, reason string, extra protocol.Message) {
		extra.Type = "P2P_RESPONSE"
		extra.RequestID = msg.RequestID
		extra.Code = code
		extra.Message = reason
		if err := vs.sendControl(extra); err != nil {
			s.logger.Debug("send P2P_RESPONSE failed", "session", vs.ID, "err", err)
		}
	}
	fail := func(code uint32, reason string) {
		s.audit(store.AuditEntry{
			UserID: nullInt64(vs.UserID), ClientID: nullInt64(int64(vs.ClientID)),
			VisitorSessionID: nullString(vs.ID), AccessMode: nullString("file_transfer"),
			RequestID: nullString(strconv.FormatUint(msg.RequestID, 10)),
			Action:    "p2p_request", Protocol: nullString("file_transfer"),
			Result: "deny", Reason: nullString(reason),
		})
		s.logger.Info("p2p request denied", "session", vs.ID, "client_id", vs.ClientID, "code", code, "reason", reason)
		reply(code, reason, protocol.Message{})
	}
	if !s.cfg.P2PEnabled {
		fail(protocol.ErrP2PUnavailable, "p2p disabled on server")
		return
	}
	if msg.P2PVersion != 0 && msg.P2PVersion != protocol.P2PProtocolVersion {
		fail(protocol.ErrP2PHandshake, "unsupported p2p version")
		return
	}
	if msg.P2PPurpose != "" && msg.P2PPurpose != protocol.P2PPurposeFileTransfer {
		fail(protocol.ErrP2PHandshake, "unsupported p2p purpose")
		return
	}
	visitorFP := strings.ToLower(strings.TrimSpace(msg.P2PCertFP))
	if len(visitorFP) != 64 || !isHexString(visitorFP) {
		fail(protocol.ErrP2PHandshake, "invalid visitor cert fingerprint")
		return
	}
	visitorEndpoints := sanitizeEndpoints(msg.P2PEndpoints, protocol.P2PMaxCandidates)

	// Same authorization surface as relayed file transfer.
	var visitorSrc netip.AddrPort
	if ap, err := netip.ParseAddrPort(net.JoinHostPort(vs.RemoteIP, "0")); err == nil {
		visitorSrc = ap
	}
	decision := s.acl.Authorize(acl.Request{
		UserID:        vs.UserID,
		TokenHash:     vs.TokenHash,
		ClientID:      vs.ClientID,
		FileTransfer:  true,
		Protocol:      protocol.ProtoFileTransfer,
		SrcIP:         visitorSrc.Addr(),
		ActiveStreams: int(vs.ActiveStreams.Load()),
		MaxStreams:    s.cfg.MaxStreamsPerClient,
	})
	if !decision.Allow {
		fail(decision.Code, decision.Reason)
		return
	}

	s.mu.RLock()
	as, online := s.agents[vs.ClientID]
	s.mu.RUnlock()
	if !online {
		fail(protocol.ErrClientOffline, "target client offline")
		return
	}
	registered, agentFP, agentVersion := as.p2pRegistration()
	if agentVersion != protocol.P2PProtocolVersion || len(registered) == 0 || len(agentFP) != 64 {
		fail(protocol.ErrP2PUnavailable, "target client does not support p2p")
		return
	}
	agentEndpoints := s.buildP2PCandidates(as)
	if len(agentEndpoints) == 0 {
		fail(protocol.ErrP2PUnavailable, "no p2p candidate endpoints")
		return
	}
	agentCtrl := as.controlConn()
	if agentCtrl == nil {
		fail(protocol.ErrP2PUnavailable, "target control channel unavailable")
		return
	}
	now := time.Now()
	s.p2pMu.Lock()
	s.cleanupP2PSessionsLocked(now)
	if s.pendingP2PCountLocked(as.ClientID, now) >= p2pMaxPendingPerAgent {
		s.p2pMu.Unlock()
		fail(protocol.ErrP2PUnavailable, "too many pending p2p sessions")
		return
	}
	s.p2pMu.Unlock()

	sessionID := randomHex(16)
	ticket := randomHex(32)
	ttl := s.cfg.P2PSessionTTL
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	expires := now.Add(ttl)

	ackCh := make(chan protocol.Message, 1)
	as.addP2PAckWaiter(sessionID, ackCh)
	defer as.removeP2PAckWaiter(sessionID)

	if err := agentCtrl.writeMessage(protocol.Message{
		Type: "P2P_PREPARE", RequestID: msg.RequestID,
		P2PSessionID: sessionID, P2PTicket: ticket,
		P2PPurpose: protocol.P2PPurposeFileTransfer,
		P2PCertFP:  visitorFP, P2PEndpoints: visitorEndpoints,
		P2PExpiresAtMs: expires.UnixMilli(),
	}); err != nil {
		fail(protocol.ErrP2PUnavailable, "send P2P_PREPARE failed: "+err.Error())
		return
	}
	timer := time.NewTimer(p2pPrepareAckTimeout)
	defer timer.Stop()
	select {
	case ack := <-ackCh:
		if ack.Code != 0 {
			reason := ack.Message
			if reason == "" {
				reason = protocol.ErrorMessage(ack.Code)
			}
			fail(protocol.ErrP2PUnavailable, "agent rejected P2P_PREPARE: "+reason)
			return
		}
	case <-timer.C:
		fail(protocol.ErrP2PUnavailable, "P2P_PREPARE ack timeout")
		return
	}

	ps := &p2pSession{
		ID: sessionID, ClientID: vs.ClientID, UserID: vs.UserID,
		VisitorSessionID: vs.ID, Purpose: protocol.P2PPurposeFileTransfer,
		AgentCertFP: agentFP, VisitorCertFP: visitorFP, Ticket: ticket,
		CreatedAt: now, ExpiresAt: expires,
	}
	s.p2pMu.Lock()
	s.cleanupP2PSessionsLocked(now)
	s.p2pSessions[sessionID] = ps
	s.p2pMu.Unlock()

	s.audit(store.AuditEntry{
		UserID: nullInt64(vs.UserID), ClientID: nullInt64(int64(vs.ClientID)),
		VisitorSessionID: nullString(vs.ID), AccessMode: nullString("file_transfer"),
		RequestID: nullString(sessionID), Action: "p2p_request",
		Protocol: nullString("file_transfer"), Result: "allow",
		Reason: nullString("endpoints=" + strconv.Itoa(len(agentEndpoints))),
	})
	s.logger.Info("p2p session issued", "session_id", sessionID, "visitor", vs.ID,
		"client_id", vs.ClientID, "candidates", agentEndpoints)
	reply(0, "", protocol.Message{
		P2PSessionID: sessionID, P2PTicket: ticket,
		P2PEndpoints: agentEndpoints, P2PCertFP: agentFP,
		P2PExpiresAtMs: expires.UnixMilli(), P2PVersion: protocol.P2PProtocolVersion,
	})
}

func (s *Server) handleP2PResult(vs *VisitorSession, msg protocol.Message) {
	now := time.Now()
	s.p2pMu.Lock()
	s.cleanupP2PSessionsLocked(now)
	ps := s.p2pSessions[msg.P2PSessionID]
	if ps != nil {
		delete(s.p2pSessions, msg.P2PSessionID)
	}
	s.p2pMu.Unlock()

	clientID := vs.ClientID
	userID := vs.UserID
	if ps != nil {
		clientID = ps.ClientID
		userID = ps.UserID
	}
	transport := strings.TrimSpace(msg.P2PTransport)
	mode := "file_transfer"
	if transport == "p2p" {
		mode = "file_transfer_p2p"
	}
	result := "allow"
	if msg.Code != 0 {
		result = "deny"
	}
	reason := "transport=" + transport
	if msg.P2PReason != "" {
		r := msg.P2PReason
		if len(r) > 200 {
			r = r[:200]
		}
		reason += "; " + r
	}
	s.audit(store.AuditEntry{
		UserID: nullInt64(userID), ClientID: nullInt64(int64(clientID)),
		VisitorSessionID: nullString(vs.ID), AccessMode: nullString(mode),
		RequestID: nullString(msg.P2PSessionID), Action: "p2p_result",
		Protocol: nullString("file_transfer"), Result: result,
		Reason: nullString(reason), BytesIn: msg.BytesIn, DurationMs: msg.DurationMs,
	})
	s.logger.Info("p2p result reported", "session_id", msg.P2PSessionID,
		"transport", transport, "code", msg.Code, "bytes", msg.BytesIn, "duration_ms", msg.DurationMs)
}
