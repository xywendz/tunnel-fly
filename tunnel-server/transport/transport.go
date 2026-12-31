// Package transport wraps WSS (WebSocket over TLS 1.3) as a net.Conn and configures yamux.
package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
)

// WSConn adapts a gorilla/websocket connection to net.Conn for yamux.
type WSConn struct {
	c   *websocket.Conn
	r   io.Reader
	wmu sync.Mutex
}

func NewWSConn(c *websocket.Conn) *WSConn { return &WSConn{c: c} }

func (w *WSConn) Read(p []byte) (int, error) {
	for {
		if w.r == nil {
			mt, r, err := w.c.NextReader()
			if err != nil {
				return 0, err
			}
			if mt != websocket.BinaryMessage {
				continue
			}
			w.r = r
		}
		n, err := w.r.Read(p)
		if errors.Is(err, io.EOF) {
			w.r = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (w *WSConn) Write(p []byte) (int, error) {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if err := w.c.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *WSConn) Close() error                       { return w.c.Close() }
func (w *WSConn) LocalAddr() net.Addr                { return w.c.UnderlyingConn().LocalAddr() }
func (w *WSConn) RemoteAddr() net.Addr               { return w.c.UnderlyingConn().RemoteAddr() }
func (w *WSConn) SetDeadline(t time.Time) error      { _ = w.SetReadDeadline(t); return w.SetWriteDeadline(t) }
func (w *WSConn) SetReadDeadline(t time.Time) error  { return w.c.SetReadDeadline(t) }
func (w *WSConn) SetWriteDeadline(t time.Time) error { return w.c.SetWriteDeadline(t) }

// TLSConfig enforces TLS 1.3 on the server side.
func ServerTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
}

// ClientTLSConfig builds a TLS 1.3 client config with optional custom CA / skip verify.
func ClientTLSConfig(caPEM []byte, insecureSkipVerify bool) (*tls.Config, error) {
	pool, err := systemCertPoolWith(caPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		RootCAs:            pool,
		InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // explicit operator opt-in
	}, nil
}

func Upgrader() websocket.Upgrader {
	return websocket.Upgrader{
		ReadBufferSize:  32 * 1024,
		WriteBufferSize: 32 * 1024,
		CheckOrigin:     func(r *http.Request) bool { return true },
	}
}

const (
	// KeepAliveInterval is how often yamux probes the peer. The interval must
	// stay below typical NAT/idle timeouts; unstable links may temporarily
	// delay or drop a probe.
	KeepAliveInterval = 15 * time.Second
	// ConnectionWriteTimeout is how long yamux waits for a send/PONG before
	// tearing down the session. A short value (e.g. 10s) kills healthy tunnels
	// during brief network jitter, so tolerate multi-second stalls.
	ConnectionWriteTimeout = 60 * time.Second
)

func yamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.KeepAliveInterval = KeepAliveInterval
	cfg.ConnectionWriteTimeout = ConnectionWriteTimeout
	cfg.LogOutput = io.Discard
	return cfg
}

// DialWSS dials a wss:// endpoint and returns a yamux session with the given role.
func DialWSS(rawURL, authHeader string, tlsCfg *tls.Config, isClient bool) (*yamux.Session, net.Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, err
	}
	if u.Scheme != "wss" {
		return nil, nil, errors.New("plaintext ws:// is disabled; use wss://")
	}
	h := http.Header{}
	if authHeader != "" {
		h.Set("Authorization", authHeader)
	}
	d := websocket.Dialer{
		TLSClientConfig:  tlsCfg,
		HandshakeTimeout: 15 * time.Second,
		ReadBufferSize:   32 * 1024,
		WriteBufferSize:  32 * 1024,
	}
	ws, _, err := d.Dial(rawURL, h)
	if err != nil {
		return nil, nil, err
	}
	conn := NewWSConn(ws)
	cfg := yamuxConfig()
	var sess *yamux.Session
	if isClient {
		sess, err = yamux.Client(conn, cfg)
	} else {
		sess, err = yamux.Server(conn, cfg)
	}
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return sess, conn, nil
}

func ServerSession(conn net.Conn) (*yamux.Session, error) {
	return yamux.Server(conn, yamuxConfig())
}

// HTTPBase converts a wss:// server address into an https:// base for REST login.
func HTTPBase(addr string) string {
	if strings.HasPrefix(addr, "wss://") {
		return "https://" + strings.TrimPrefix(addr, "wss://")
	}
	if strings.HasPrefix(addr, "ws://") {
		return "http://" + strings.TrimPrefix(addr, "ws://")
	}
	return addr
}

// WSSBase converts an https:// base into wss:// for the tunnel upgrade.
func WSSBase(addr string) string {
	if strings.HasPrefix(addr, "https://") {
		return "wss://" + strings.TrimPrefix(addr, "https://")
	}
	return addr
}

// HTTPClient returns an http.Client using the same TLS settings as the WSS dialer.
func HTTPClient(tlsCfg *tls.Config) *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   tlsCfg,
			ForceAttemptHTTP2: false,
		},
	}
}

func systemCertPoolWith(caPEM []byte) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if len(caPEM) > 0 && !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("failed to parse CA certificate")
	}
	return pool, nil
}
