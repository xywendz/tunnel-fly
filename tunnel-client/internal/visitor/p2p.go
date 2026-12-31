package visitor

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"

	"tunnel-client/internal/protocol"
	"tunnel-client/internal/transport"
)

const p2pRequestTimeout = 2 * time.Second

type p2pSignalError struct {
	code uint32
	msg  string
}

func (e *p2pSignalError) Error() string {
	if e.msg != "" {
		return fmt.Sprintf("p2p signaling rejected: %s (%d)", e.msg, e.code)
	}
	return fmt.Sprintf("p2p signaling rejected (%d): %s", e.code, protocol.ErrorMessage(e.code))
}

type p2pResponseInfo struct {
	SessionID string
	Ticket    string
	Endpoints []string
	AgentFP   string
}

func (e *Engine) p2pEligible(now time.Time) bool {
	if !e.cfg.P2P.IsEnabled() {
		return false
	}
	e.p2pStateMu.Lock()
	defer e.p2pStateMu.Unlock()
	return !now.Before(e.p2pFailUntil)
}

func (e *Engine) markP2PFailure(now time.Time) {
	cd := e.cfg.P2P.FailureCooldown
	if cd <= 0 {
		return
	}
	e.p2pStateMu.Lock()
	e.p2pFailUntil = now.Add(cd)
	e.p2pStateMu.Unlock()
}

func (e *Engine) markP2PSuccess() {
	e.p2pStateMu.Lock()
	e.p2pFailUntil = time.Time{}
	e.p2pStateMu.Unlock()
}

func (e *Engine) resetP2PFailure() {
	e.p2pStateMu.Lock()
	e.p2pFailUntil = time.Time{}
	e.p2pStateMu.Unlock()
}

func (e *Engine) deliverP2PResponse(msg protocol.Message) {
	e.p2pPendingMu.Lock()
	ch := e.p2pPendingResp[msg.RequestID]
	e.p2pPendingMu.Unlock()
	if ch != nil {
		select {
		case ch <- msg:
		default:
		}
	}
}

func (e *Engine) failAllP2PPending(msg protocol.Message) {
	e.p2pPendingMu.Lock()
	for _, ch := range e.p2pPendingResp {
		select {
		case ch <- msg:
		default:
		}
	}
	e.p2pPendingMu.Unlock()
}

// requestP2PSession asks the server to authorize one direct-connect session
// and returns the agent candidates, cert fingerprint and one-time ticket.
func (e *Engine) requestP2PSession(ctx context.Context) (p2pResponseInfo, error) {
	if !e.cfg.P2P.IsEnabled() {
		return p2pResponseInfo{}, errors.New("p2p disabled on visitor")
	}
	e.mu.Lock()
	ctrl := e.ctrl
	e.mu.Unlock()
	if ctrl == nil {
		return p2pResponseInfo{}, errors.New("visitor control channel unavailable")
	}
	reqID := protocol.NewRequestID()
	ch := make(chan protocol.Message, 1)
	e.p2pPendingMu.Lock()
	if e.p2pPendingResp == nil {
		e.p2pPendingResp = make(map[uint64]chan protocol.Message)
	}
	e.p2pPendingResp[reqID] = ch
	e.p2pPendingMu.Unlock()
	defer func() {
		e.p2pPendingMu.Lock()
		delete(e.p2pPendingResp, reqID)
		e.p2pPendingMu.Unlock()
	}()
	if err := e.writeControl(ctrl, protocol.Message{
		Type: "P2P_REQUEST", RequestID: reqID,
		P2PVersion: protocol.P2PProtocolVersion,
		P2PPurpose: protocol.P2PPurposeFileTransfer,
		P2PCertFP:  e.p2pCertFP,
	}); err != nil {
		return p2pResponseInfo{}, fmt.Errorf("send P2P_REQUEST: %w", err)
	}
	wait := p2pRequestTimeout
	if dl, ok := ctx.Deadline(); ok {
		if d := time.Until(dl); d < wait {
			wait = d
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case resp := <-ch:
		if resp.Type != "P2P_RESPONSE" {
			code := resp.Code
			if code == 0 {
				code = protocol.ErrP2PUnavailable
			}
			msg := resp.Message
			if msg == "" {
				msg = protocol.ErrorMessage(code)
			}
			return p2pResponseInfo{SessionID: resp.P2PSessionID}, &p2pSignalError{code: code, msg: msg}
		}
		if resp.Code != 0 {
			msg := resp.Message
			if msg == "" {
				msg = protocol.ErrorMessage(resp.Code)
			}
			return p2pResponseInfo{SessionID: resp.P2PSessionID}, &p2pSignalError{code: resp.Code, msg: msg}
		}
		if resp.P2PSessionID == "" || resp.P2PTicket == "" || resp.P2PCertFP == "" || len(resp.P2PEndpoints) == 0 {
			return p2pResponseInfo{SessionID: resp.P2PSessionID}, errors.New("incomplete P2P_RESPONSE from server")
		}
		if !transport.ValidCertFingerprint(resp.P2PCertFP) {
			return p2pResponseInfo{SessionID: resp.P2PSessionID}, errors.New("invalid agent certificate fingerprint in P2P_RESPONSE")
		}
		endpoints := sanitizeVisitorEndpoints(resp.P2PEndpoints)
		if len(endpoints) == 0 {
			return p2pResponseInfo{SessionID: resp.P2PSessionID}, errors.New("no valid P2P candidate endpoints")
		}
		return p2pResponseInfo{
			SessionID: resp.P2PSessionID, Ticket: resp.P2PTicket,
			Endpoints: endpoints, AgentFP: strings.ToLower(resp.P2PCertFP),
		}, nil
	case <-ctx.Done():
		return p2pResponseInfo{}, ctx.Err()
	case <-timer.C:
		return p2pResponseInfo{}, errors.New("P2P_REQUEST timeout")
	case <-e.stopCh:
		return p2pResponseInfo{}, errors.New("visitor stopped")
	}
}

func sanitizeVisitorEndpoints(list []string) []string {
	seen := make(map[string]struct{}, len(list))
	out := make([]string, 0, len(list))
	for _, raw := range list {
		ap, err := netip.ParseAddrPort(strings.TrimSpace(raw))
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
		if len(out) >= protocol.P2PMaxCandidates {
			break
		}
	}
	return out
}

// openP2PFileTransferStream performs signaling, parallel candidate dialing,
// TLS fingerprint verification, P2P_BIND and the yamux/StreamHeader handshake.
// The returned sessionID is non-empty whenever the server issued a P2P session,
// even if dialing failed, so the caller can report fallback results for audit.
func (e *Engine) openP2PFileTransferStream(ctx context.Context) (net.Conn, string, error) {
	info, err := e.requestP2PSession(ctx)
	if err != nil {
		return nil, info.SessionID, err
	}
	dialCtx := ctx
	var cancel context.CancelFunc
	if timeout := e.cfg.P2P.ConnectTimeout; timeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	conn, err := e.dialP2PCandidates(dialCtx, info)
	if err != nil {
		if ctx.Err() != nil {
			return nil, info.SessionID, ctx.Err()
		}
		return nil, info.SessionID, err
	}

	ycfg := yamux.DefaultConfig()
	ycfg.KeepAliveInterval = 15 * time.Second
	ycfg.ConnectionWriteTimeout = 30 * time.Second
	ycfg.LogOutput = io.Discard
	sess, err := yamux.Client(conn, ycfg)
	if err != nil {
		_ = conn.Close()
		return nil, info.SessionID, fmt.Errorf("p2p yamux client: %w", err)
	}
	stream, err := sess.OpenStream()
	if err != nil {
		_ = sess.Close()
		return nil, info.SessionID, fmt.Errorf("p2p open stream: %w", err)
	}
	h := protocol.StreamHeader{
		RequestID: protocol.NewRequestID(),
		Protocol:  protocol.ProtoFileTransfer,
		Flags:     protocol.FlagFileTransfer | protocol.FlagP2P,
		ClientID:  e.clientID.Load(),
	}
	h.SetSource(netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
	hsDeadline := time.Now().Add(15 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(hsDeadline) {
		hsDeadline = dl
	}
	_ = stream.SetDeadline(hsDeadline)
	if err := h.WriteHeader(stream); err != nil {
		_ = sess.Close()
		return nil, info.SessionID, fmt.Errorf("write p2p stream header: %w", err)
	}
	code, err := protocol.ReadAck(stream)
	if err != nil {
		_ = sess.Close()
		return nil, info.SessionID, fmt.Errorf("read p2p stream ack: %w", err)
	}
	_ = stream.SetDeadline(time.Time{})
	if code != 0 {
		_ = sess.Close()
		if code >= protocol.ErrFileDisabled && code <= protocol.ErrFileCancelled {
			return nil, info.SessionID, &FileTransferError{Code: code}
		}
		return nil, info.SessionID, fmt.Errorf("p2p stream rejected: %s (%d)", protocol.ErrorMessage(code), code)
	}
	e.logger.Debug("访问端 P2P 文件传输流已建立", "p2p_session_id", info.SessionID, "request_id", h.RequestID)
	e.active.Add(1)
	return &p2pStreamConn{Conn: stream, sess: sess, onClose: func() { e.active.Add(-1) }}, info.SessionID, nil
}

type p2pDialResult struct {
	cand string
	conn net.Conn
	err  error
}

func (e *Engine) dialP2PCandidates(ctx context.Context, info p2pResponseInfo) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan p2pDialResult, len(info.Endpoints))
	var wg sync.WaitGroup
	for _, cand := range info.Endpoints {
		cand := cand
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := dialP2PCandidate(dialCtx, cand, info, e.p2pCert)
			select {
			case results <- p2pDialResult{cand: cand, conn: conn, err: err}:
			case <-dialCtx.Done():
				if conn != nil {
					_ = conn.Close()
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()
	var errs []string
	got := 0
	for res := range results {
		got++
		if res.err == nil && res.conn != nil {
			cancel()
			remaining := len(info.Endpoints) - got
			// Drain the remaining results in the background and close any
			// connections that won the race after our winner.
			go func(n int) {
				for i := 0; i < n; i++ {
					r, ok := <-results
					if !ok {
						return
					}
					if r.conn != nil {
						_ = r.conn.Close()
					}
				}
			}(remaining)
			return res.conn, nil
		}
		if res.err != nil {
			errs = append(errs, res.cand+": "+res.err.Error())
		} else {
			errs = append(errs, res.cand+": no connection")
		}
	}
	if len(errs) == 0 {
		return nil, fmt.Errorf("all P2P candidates failed: %s", strings.Join(info.Endpoints, ", "))
	}
	msg := "all P2P candidates failed: " + strings.Join(errs, "; ")
	if len(msg) > 500 {
		msg = msg[:500] + "..."
	}
	return nil, errors.New(msg)
}

func dialP2PCandidate(ctx context.Context, cand string, info p2pResponseInfo, cert tls.Certificate) (net.Conn, error) {
	d := &net.Dialer{}
	raw, err := d.DialContext(ctx, "tcp", cand)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	ok := false
	defer func() {
		if !ok {
			stop()
			_ = raw.Close()
		}
	}()
	if dl, has := ctx.Deadline(); has {
		_ = raw.SetDeadline(dl)
	}
	tlsConn := tls.Client(raw, &tls.Config{
		InsecureSkipVerify:    true,
		ServerName:            info.SessionID,
		MinVersion:            tls.VersionTLS13,
		NextProtos:            []string{protocol.P2PALPN},
		Certificates:          []tls.Certificate{cert},
		VerifyPeerCertificate: transport.VerifyP2PFingerprint(info.AgentFP),
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if tlsConn.ConnectionState().NegotiatedProtocol != protocol.P2PALPN {
		return nil, errors.New("p2p ALPN mismatch")
	}
	if err := protocol.WriteMessage(tlsConn, protocol.Message{
		Type: "P2P_BIND", P2PSessionID: info.SessionID,
		P2PTicket: info.Ticket, P2PPurpose: protocol.P2PPurposeFileTransfer,
	}); err != nil {
		return nil, err
	}
	ack, err := protocol.ReadMessage(tlsConn)
	if err != nil {
		return nil, err
	}
	if ack.Type != "P2P_BIND_ACK" {
		return nil, fmt.Errorf("unexpected p2p bind response: %s", ack.Type)
	}
	if ack.Code != 0 {
		msg := ack.Message
		if msg == "" {
			msg = protocol.ErrorMessage(ack.Code)
		}
		return nil, fmt.Errorf("p2p bind rejected: %s (%d)", msg, ack.Code)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !stop() {
		return nil, errors.New("p2p dial canceled")
	}
	_ = tlsConn.SetDeadline(time.Time{})
	ok = true
	return tlsConn, nil
}

type p2pStreamConn struct {
	net.Conn
	sess    *yamux.Session
	onClose func()
	once    sync.Once
}

func (c *p2pStreamConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		_ = c.sess.Close()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

// reportP2PResult sends a best-effort audit summary to the server.
func (e *Engine) reportP2PResult(sessionID, transportName string, code uint32, bytes int64, duration time.Duration, reason string) {
	if sessionID == "" {
		return
	}
	e.mu.Lock()
	ctrl := e.ctrl
	e.mu.Unlock()
	if ctrl == nil {
		return
	}
	if len(reason) > 300 {
		reason = reason[:300]
	}
	msg := protocol.Message{
		Type: "P2P_RESULT", P2PSessionID: sessionID,
		P2PTransport: transportName, Code: code,
		BytesIn: bytes, DurationMs: duration.Milliseconds(), P2PReason: reason,
	}
	go func() { _ = e.writeControl(ctrl, msg) }()
}
