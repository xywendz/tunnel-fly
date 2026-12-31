package server_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"tunnel-client/internal/agent"
	"tunnel-client/internal/protocol"
	"tunnel-client/internal/visitor"
	"tunnel-server/server"
)

func generateCert(t *testing.T, dir string) (certFile, keyFile string, root *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tunnel-fly-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	root = x509.NewCertPool()
	root.AddCert(cert)
	return
}

func startServer(t *testing.T) (*server.Server, string, *x509.CertPool) {
	t.Helper()
	return startServerWith(t, nil)
}

func startServerWith(t *testing.T, mutate func(*server.Config)) (*server.Server, string, *x509.CertPool) {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile, root := generateCert(t, dir)
	cfg := server.DefaultConfig()
	if mutate != nil {
		mutate(&cfg)
	}
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.CertFile = certFile
	cfg.KeyFile = keyFile
	cfg.DBPath = filepath.Join(dir, "server.db")
	cfg.AdminUser = "admin"
	cfg.AdminPassword = "test-password-123"
	cfg.PortStart = 21000
	cfg.PortEnd = 21100
	s, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Start() }()
	deadline := time.Now().Add(5 * time.Second)
	for s.Addr() == "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s.Addr() == "" {
		t.Fatal("server did not start")
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, certFile, root
}

func apiCall(t *testing.T, root *x509.CertPool, method, url, token string, body any) map[string]any {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: root, MinVersion: tls.VersionTLS13}}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func dataMap(t *testing.T, resp map[string]any) map[string]any {
	t.Helper()
	if resp["code"] != float64(0) {
		t.Fatalf("API error: %+v", resp)
	}
	d, ok := resp["data"].(map[string]any)
	if !ok {
		t.Fatalf("unexpected data: %+v", resp)
	}
	return d
}

func makeTargetServer(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("HELLO-FROM-INTRANET"))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func httpGetPlain(t *testing.T, addr string, timeout time.Duration) (string, error) {
	t.Helper()
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get("http://" + addr + "/")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b), nil
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not met before timeout")
}

type fakeTUN struct {
	closed chan struct{}
	out    chan []byte
}

func (f *fakeTUN) Read([][]byte, []int, int) (int, error) { <-f.closed; return 0, io.EOF }
func (f *fakeTUN) Write(bufs [][]byte, _ int) (int, error) {
	for _, b := range bufs {
		cp := append([]byte(nil), b...)
		select {
		case f.out <- cp:
		default:
		}
	}
	return len(bufs), nil
}
func (f *fakeTUN) Close() error {
	select {
	case <-f.closed:
	default:
		close(f.closed)
	}
	return nil
}
func (f *fakeTUN) Name() (string, error)    { return "tun-test", nil }
func (f *fakeTUN) File() *os.File           { return nil }
func (f *fakeTUN) Events() <-chan tun.Event { return nil }
func (f *fakeTUN) MTU() (int, error)        { return 1420, nil }
func (f *fakeTUN) BatchSize() int           { return 1 }

var _ tun.Device = (*fakeTUN)(nil)

func TestEndToEndPublicPortAndHostProxy(t *testing.T) {
	s, certFile, root := startServer(t)
	base := "https://" + s.Addr()
	login := dataMap(t, apiCall(t, root, "POST", base+"/api/v1/auth/login", "", map[string]string{
		"username": "admin", "password": "test-password-123",
	}))
	adminToken := login["access_token"].(string)

	// The Agent only needs the server address; host_id + token are generated
	// and reported by the agent itself (here pinned for test determinism).
	rawHost := "HOST-E2E1-0001-0002-0003"
	rawToken := "tkn_e2e_agent_self_reported"

	targetIP, targetPort := makeTargetServer(t)
	agentCfg := &agent.Config{}
	agentCfg.Server.Address = base
	agentCfg.Server.CACert = certFile
	agentCfg.Client.HostID = rawHost
	agentCfg.Client.Token = rawToken
	agentCfg.Client.Name = "e2e-agent"
	agentCfg.Services = []protocol.Service{
		{Name: "web", Protocol: "http", LocalIP: targetIP, LocalPort: targetPort, DesiredPublicPort: 21080, Enabled: true},
	}
	agentCfg.Routes = []protocol.Route{
		{Name: "lan", CIDR: "127.0.0.0/8", PortPolicy: "all", Enabled: true},
	}
	a, err := agent.New(agentCfg)
	if err != nil {
		t.Fatal(err)
	}
	a.Start()
	defer a.Stop()

	waitFor(t, 10*time.Second, func() bool { return a.ClientID() != 0 })
	clientID := a.ClientID()

	// Wait for routes to be registered; the visitor inherits all routes
	// declared by the bound controlled end without any token route ACL.
	waitFor(t, 10*time.Second, func() bool {
		resp := apiCall(t, root, "GET",
			fmt.Sprintf("%s/api/v1/clients/%d/routes", base, clientID), adminToken, nil)
		if resp["code"] != float64(0) || resp["data"] == nil {
			return false
		}
		return len(resp["data"].([]any)) > 0
	})

	// Mode A: public port transparent forwarding.
	waitFor(t, 5*time.Second, func() bool {
		body, err := httpGetPlain(t, "127.0.0.1:21080", 400*time.Millisecond)
		return err == nil && body == "HELLO-FROM-INTRANET"
	})

	// Mode C: visitor local listener using ROUTE_MODE StreamHeader.
	visitorCfg := &visitor.Config{}
	visitorCfg.Server.Address = base
	t.Setenv("TUNNEL_CA_FILE", certFile)
	visitorCfg.Auth.Username = "admin"
	visitorCfg.Auth.Password = "test-password-123"
	visitorCfg.Auth.HostID = rawHost
	visitorCfg.Auth.Token = rawToken
	visitorCfg.Mode = "local_listen"
	visitorCfg.LocalListeners = []visitor.LocalListener{{
		Listen: "127.0.0.1:0", Target: fmt.Sprintf("%s:%d", targetIP, targetPort),
	}}
	vLocal, err := visitor.New(visitorCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := vLocal.Start(); err != nil {
		t.Fatal(err)
	}
	defer vLocal.Stop()
	waitFor(t, 5*time.Second, func() bool { return len(vLocal.Routes()) > 0 })
	addrs := vLocal.LocalAddrs()
	if len(addrs) != 1 {
		t.Fatalf("expected 1 local listener, got %v", addrs)
	}
	body, err := httpGetPlain(t, addrs[0], 5*time.Second)
	if err != nil || body != "HELLO-FROM-INTRANET" {
		t.Fatalf("visitor local listener failed: body=%q err=%v", body, err)
	}

	// Mode D: host proxy via gVisor netstack with synthetic TCP packets.
	fake := &fakeTUN{closed: make(chan struct{}), out: make(chan []byte, 256)}
	visitorCfg.Mode = "host_proxy"
	v, err := visitor.NewWithOptions(visitorCfg, fake, visitor.NoopRouteManager{})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Start(); err != nil {
		t.Fatal(err)
	}
	defer v.Stop()
	waitFor(t, 5*time.Second, func() bool { return len(v.Routes()) > 0 })

	ep := v.StackEndpoint()
	client := &tcpPacketClient{
		ep: ep, out: fake.out, src: netip.MustParseAddr("198.18.0.2"), dst: netip.MustParseAddr(targetIP),
		sport: 45678, dport: uint16(targetPort), seq: 1000,
	}
	body, err = client.exchange([]byte("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"), 5*time.Second)
	if err != nil {
		t.Fatalf("host proxy TCP exchange failed: %v", err)
	}
	if !strings.Contains(body, "HELLO-FROM-INTRANET") {
		t.Fatalf("unexpected response: %q", body)
	}
}

// tcpPacketClient drives a minimal TCP state machine through gVisor's channel endpoint.
type tcpPacketClient struct {
	ep           *channel.Endpoint
	out          <-chan []byte
	src, dst     netip.Addr
	sport, dport uint16
	seq, ack     uint32
}

func (c *tcpPacketClient) send(flags header.TCPFlags, payload []byte) {
	src := tcpip.AddrFrom4(c.src.As4())
	dst := tcpip.AddrFrom4(c.dst.As4())
	tcp := header.TCP(make([]byte, header.TCPMinimumSize+len(payload)))
	tcp.Encode(&header.TCPFields{
		SrcPort: c.sport, DstPort: c.dport, SeqNum: c.seq, AckNum: c.ack,
		DataOffset: header.TCPMinimumSize, Flags: flags, WindowSize: 65535,
	})
	copy(tcp.Payload(), payload)
	tcp.SetChecksum(0)
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(len(tcp)))
	tcp.SetChecksum(^checksum.Checksum(tcp, xsum))

	ip := header.IPv4(make([]byte, header.IPv4MinimumSize))
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(header.IPv4MinimumSize + len(tcp)),
		TTL:         64, Protocol: uint8(header.TCPProtocolNumber), SrcAddr: src, DstAddr: dst,
	})
	ip.SetChecksum(0)
	ip.SetChecksum(^checksum.Checksum(ip, 0))

	buf := append([]byte(ip), tcp...)
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(buf)})
	c.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
	c.seq += uint32(len(payload))
	if flags&header.TCPFlagSyn != 0 {
		c.seq++
	}
}

func (c *tcpPacketClient) recv(timeout time.Duration) (header.TCP, []byte, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var b []byte
		select {
		case b = <-c.out:
		case <-time.After(time.Until(deadline)):
			return nil, nil, fmt.Errorf("timeout waiting for TCP packet")
		}
		if len(b) < header.IPv4MinimumSize || b[0]>>4 != 4 {
			continue
		}
		ip := header.IPv4(b)
		if ip.Protocol() != uint8(header.TCPProtocolNumber) {
			continue
		}
		tcp := header.TCP(ip.Payload())
		if tcp.SourcePort() != c.dport || tcp.DestinationPort() != c.sport {
			continue
		}
		return tcp, tcp.Payload(), nil
	}
	return nil, nil, fmt.Errorf("timeout waiting for TCP packet")
}

func (c *tcpPacketClient) exchange(req []byte, timeout time.Duration) (string, error) {
	c.send(header.TCPFlagSyn, nil)
	synack, _, err := c.recv(timeout)
	if err != nil {
		return "", err
	}
	if synack.Flags()&(header.TCPFlagSyn|header.TCPFlagAck) != (header.TCPFlagSyn | header.TCPFlagAck) {
		return "", fmt.Errorf("expected SYN-ACK, got flags %#x", synack.Flags())
	}
	c.ack = synack.SequenceNumber() + 1
	c.send(header.TCPFlagAck, nil)
	c.send(header.TCPFlagAck|header.TCPFlagPsh, req)

	var out bytes.Buffer
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		tcp, payload, err := c.recv(time.Until(deadline))
		if err != nil {
			return "", err
		}
		c.ack = tcp.SequenceNumber() + uint32(len(payload))
		if tcp.Flags()&header.TCPFlagAck != 0 {
			c.ack = tcp.AckNumber()
		}
		out.Write(payload)
		if strings.Contains(out.String(), "HELLO-FROM-INTRANET") {
			return out.String(), nil
		}
	}
	return "", fmt.Errorf("no response payload, got %q", out.String())
}

// TestAgentHostIdentityAndTokenPairing verifies the host-id + token pairing
// model: an agent only needs the server address and its own host identity; the
// same token string on different hosts is allowed; the same host with a
// different token is rejected; admins can view the pairing token; and visitors
// pair using host_id + token.
func TestAgentHostIdentityAndTokenPairing(t *testing.T) {
	s, certFile, root := startServer(t)
	base := "https://" + s.Addr()
	login := dataMap(t, apiCall(t, root, "POST", base+"/api/v1/auth/login", "", map[string]string{
		"username": "admin", "password": "test-password-123",
	}))
	adminToken := login["access_token"].(string)
	hostA := "HOST-E2E1-AAAA-BBBB-CCCC"
	hostB := "HOST-E2E2-DDDD-EEEE-FFFF"
	rawToken := "tkn_gui_self_reported_1"

	newAgent := func(name, hostID, token string) *agent.Agent {
		cfg := &agent.Config{}
		cfg.Server.Address = base
		cfg.Server.CACert = certFile
		cfg.Client.HostID = hostID
		cfg.Client.Token = token
		cfg.Client.Name = name
		a, err := agent.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	// Agent reports host id + token: connected and visible in /api/v1/clients.
	good := newAgent("gui-agent", hostA, rawToken)
	good.Start()
	defer good.Stop()
	if err := good.WaitConnected(8 * time.Second); err != nil {
		t.Fatalf("agent did not connect: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool {
		clients := apiCall(t, root, "GET", base+"/api/v1/clients", adminToken, nil)
		list, ok := clients["data"].([]any)
		if !ok || len(list) != 1 {
			return false
		}
		c := list[0].(map[string]any)
		tid, ok := c["token_id"].(map[string]any)
		return c["name"] == "gui-agent" && c["host_id"] == hostA && c["status"] == "online" && ok && tid["Valid"] == true
	})
	clientA := good.ClientID()

	// Admin views the plaintext token; the audit trail records the access.
	tokResp := dataMap(t, apiCall(t, root, "GET", fmt.Sprintf("%s/api/v1/clients/%d/token", base, clientA), adminToken, nil))
	if tokResp["token"] != rawToken || tokResp["host_id"] != hostA {
		t.Fatalf("token view mismatch: %+v", tokResp)
	}
	audit := apiCall(t, root, "GET", base+"/api/v1/audit?limit=50", adminToken, nil)
	auditJSON, _ := json.Marshal(audit)
	if !strings.Contains(string(auditJSON), "view_token") {
		t.Fatalf("audit missing view_token: %s", auditJSON)
	}

	// Same host + same token is idempotent: reconnecting reuses the same client.
	good.Stop()
	again := newAgent("gui-agent-renamed", hostA, rawToken)
	again.Start()
	defer again.Stop()
	if err := again.WaitConnected(8 * time.Second); err != nil {
		t.Fatalf("reconnect with same identity failed: %v", err)
	}
	if again.ClientID() != clientA {
		t.Fatalf("same host+token created new client: %d vs %d", again.ClientID(), clientA)
	}

	// Same token string on another host is accepted (host id scopes the token).
	other := newAgent("gui-agent-2", hostB, rawToken)
	other.Start()
	defer other.Stop()
	if err := other.WaitConnected(8 * time.Second); err != nil {
		t.Fatalf("same token on another host rejected: %v", err)
	}
	if other.ClientID() == clientA {
		t.Fatalf("different host reused client %d", clientA)
	}

	// Same host with a different token is rejected.
	conflict := newAgent("gui-agent-conflict", hostA, "tkn_another_token_999")
	conflict.Start()
	defer conflict.Stop()
	if err := conflict.WaitConnected(6 * time.Second); err == nil || !strings.Contains(err.Error(), "占用") {
		t.Fatalf("expected host/token conflict rejection, got: %v", err)
	}

	// A normal user cannot view the token, but can pair with host_id + token.
	apiCall(t, root, "POST", base+"/api/v1/users", adminToken, map[string]any{
		"username": "alice", "password": "otherpass123", "role": "user",
	})
	alice := dataMap(t, apiCall(t, root, "POST", base+"/api/v1/auth/login", "", map[string]string{
		"username": "alice", "password": "otherpass123",
	}))
	aliceToken := alice["access_token"].(string)
	if resp := apiCall(t, root, "GET", fmt.Sprintf("%s/api/v1/clients/%d/token", base, clientA), aliceToken, nil); resp["code"] == float64(0) {
		t.Fatalf("non-admin user could view token: %+v", resp)
	}
	vis := dataMap(t, apiCall(t, root, "POST", base+"/api/v1/visitor/login", aliceToken, map[string]any{
		"username": "alice", "password": "otherpass123", "host_id": hostA, "token": rawToken,
	}))
	if uint32(vis["client_id"].(float64)) != clientA || vis["host_id"] != hostA {
		t.Fatalf("visitor paired to wrong client: %+v", vis)
	}
	// Wrong token for a valid host is rejected.
	bad := apiCall(t, root, "POST", base+"/api/v1/visitor/login", aliceToken, map[string]any{
		"username": "alice", "password": "otherpass123", "host_id": hostA, "token": "tkn_wrong_token_000",
	})
	if bad["code"] != float64(protocol.ErrTokenInvalid) {
		t.Fatalf("expected invalid token error, got %+v", bad)
	}
	// Missing host_id is rejected.
	missing := apiCall(t, root, "POST", base+"/api/v1/visitor/login", aliceToken, map[string]any{
		"username": "alice", "password": "otherpass123", "token": rawToken,
	})
	if missing["code"] != float64(protocol.ErrTokenInvalid) {
		t.Fatalf("expected invalid host error, got %+v", missing)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestHeartbeatAndAutoReconnectAfterDrop covers unstable-network behavior:
// repeated control PING/PONG keep the tunnel alive, and after an abrupt
// disconnect both the agent (controlled end) and visitor (access end) recover
// automatically without restarting the client or clicking connect again.
func TestHeartbeatAndAutoReconnectAfterDrop(t *testing.T) {
	const hb = 200 * time.Millisecond
	s, certFile, root := startServerWith(t, func(cfg *server.Config) {
		cfg.HeartbeatInterval = hb
	})
	base := "https://" + s.Addr()
	login := dataMap(t, apiCall(t, root, "POST", base+"/api/v1/auth/login", "", map[string]string{
		"username": "admin", "password": "test-password-123",
	}))
	adminToken := login["access_token"].(string)
	rawHost := "HOST-E2E3-0001-0002-0003"
	rawToken := "tkn_e2e_reconnect"

	targetIP, targetPort := makeTargetServer(t)
	agentCfg := &agent.Config{}
	agentCfg.Server.Address = base
	agentCfg.Server.CACert = certFile
	agentCfg.Client.HostID = rawHost
	agentCfg.Client.Token = rawToken
	agentCfg.Client.Name = "reconnect-agent"
	agentCfg.Client.HeartbeatInterval = hb
	agentCfg.Client.ReconnectMin = 100 * time.Millisecond
	agentCfg.Client.ReconnectMax = 400 * time.Millisecond
	agentCfg.Routes = []protocol.Route{
		{Name: "lan", CIDR: "127.0.0.0/8", PortPolicy: "all", Enabled: true},
	}
	a, err := agent.New(agentCfg)
	if err != nil {
		t.Fatal(err)
	}
	agentLog := &syncBuffer{}
	a.SetLogger(slog.New(slog.NewTextHandler(agentLog, nil)))
	a.Start()
	defer a.Stop()
	waitFor(t, 8*time.Second, func() bool { return a.ClientID() != 0 })
	clientID := a.ClientID()

	visitorCfg := &visitor.Config{}
	visitorCfg.Server.Address = base
	t.Setenv("TUNNEL_CA_FILE", certFile)
	visitorCfg.Auth.Username = "admin"
	visitorCfg.Auth.Password = "test-password-123"
	visitorCfg.Auth.HostID = rawHost
	visitorCfg.Auth.Token = rawToken
	visitorCfg.Mode = "local_listen"
	visitorCfg.HeartbeatInterval = hb
	visitorCfg.LocalListeners = []visitor.LocalListener{{
		Listen: "127.0.0.1:0", Target: fmt.Sprintf("%s:%d", targetIP, targetPort),
	}}
	v, err := visitor.New(visitorCfg)
	if err != nil {
		t.Fatal(err)
	}
	visitorLog := &syncBuffer{}
	v.SetLogger(slog.New(slog.NewTextHandler(visitorLog, nil)))
	if err := v.Start(); err != nil {
		t.Fatal(err)
	}
	defer v.Stop()

	assertTraffic := func(step string) {
		t.Helper()
		waitFor(t, 8*time.Second, func() bool {
			return a.Connected() && v.Connected() && len(v.Routes()) > 0
		})
		addrs := v.LocalAddrs()
		if len(addrs) != 1 {
			t.Fatalf("%s: expected 1 local listener, got %v", step, addrs)
		}
		body, err := httpGetPlain(t, addrs[0], 3*time.Second)
		if err != nil || body != "HELLO-FROM-INTRANET" {
			t.Fatalf("%s: visitor traffic failed: body=%q err=%v", step, body, err)
		}
	}
	assertTraffic("initial")

	// Survive multiple heartbeat cycles (the old server ignored visitor PINGs,
	// so the visitor control deadline expired after 3 heartbeats).
	time.Sleep(6 * hb)
	assertTraffic("after heartbeats")

	for cycle := 1; cycle <= 2; cycle++ {
		apiCall(t, root, "POST", fmt.Sprintf("%s/api/v1/clients/%d/disconnect", base, clientID), adminToken, nil)
		waitFor(t, 8*time.Second, func() bool { return !a.Connected() && !v.Connected() })
		assertTraffic(fmt.Sprintf("auto-reconnect #%d", cycle))
	}

	al := agentLog.String()
	vl := visitorLog.String()
	for _, want := range []string{"被控端已连接服务端", "被控端已断开连接", "被控端正在连接服务端"} {
		if !strings.Contains(al, want) {
			t.Fatalf("agent log missing %q:/n%s", want, al)
		}
	}
	if n := strings.Count(al, "被控端已断开连接"); n < 2 {
		t.Fatalf("expected >=2 agent disconnect logs, got %d:/n%s", n, al)
	}
	for _, want := range []string{"访问端已连接被控端", "访问端已断开连接", "访问端正在连接服务端"} {
		if !strings.Contains(vl, want) {
			t.Fatalf("visitor log missing %q:/n%s", want, vl)
		}
	}
	if n := strings.Count(vl, "访问端已断开连接"); n < 2 {
		t.Fatalf("expected >=2 visitor disconnect logs, got %d:/n%s", n, vl)
	}
}

// TestVisitorStatusTracksAgentOffline ensures the visitor never reports a
// connected target after the controlled end goes offline, and recovers when
// the controlled end comes back with the same pairing token.
func TestVisitorStatusTracksAgentOffline(t *testing.T) {
	const hb = 200 * time.Millisecond
	s, certFile, root := startServerWith(t, func(cfg *server.Config) {
		cfg.HeartbeatInterval = hb
	})
	base := "https://" + s.Addr()
	login := dataMap(t, apiCall(t, root, "POST", base+"/api/v1/auth/login", "", map[string]string{
		"username": "admin", "password": "test-password-123",
	}))
	adminToken := login["access_token"].(string)
	rawHost := "HOST-E2E4-0001-0002-0003"
	rawToken := "tkn_e2e_offline_status"

	targetIP, targetPort := makeTargetServer(t)
	makeAgent := func() *agent.Agent {
		cfg := &agent.Config{}
		cfg.Server.Address = base
		cfg.Server.CACert = certFile
		cfg.Client.HostID = rawHost
		cfg.Client.Token = rawToken
		cfg.Client.Name = "offline-status-agent"
		cfg.Client.HeartbeatInterval = hb
		cfg.Client.ReconnectMin = 100 * time.Millisecond
		cfg.Routes = []protocol.Route{
			{Name: "lan", CIDR: "127.0.0.0/8", PortPolicy: "all", Enabled: true},
		}
		a, err := agent.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := makeAgent()
	a.Start()
	waitFor(t, 8*time.Second, func() bool { return a.Connected() })

	visitorCfg := &visitor.Config{}
	visitorCfg.Server.Address = base
	t.Setenv("TUNNEL_CA_FILE", certFile)
	visitorCfg.Auth.Username = "admin"
	visitorCfg.Auth.Password = "test-password-123"
	visitorCfg.Auth.HostID = rawHost
	visitorCfg.Auth.Token = rawToken
	visitorCfg.Mode = "local_listen"
	visitorCfg.HeartbeatInterval = hb
	visitorCfg.LocalListeners = []visitor.LocalListener{{
		Listen: "127.0.0.1:0", Target: fmt.Sprintf("%s:%d", targetIP, targetPort),
	}}
	v, err := visitor.New(visitorCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Start(); err != nil {
		t.Fatal(err)
	}
	defer v.Stop()
	waitFor(t, 8*time.Second, func() bool { return v.Connected() })

	// Controlled end goes offline: visitor must stop reporting connected.
	a.Stop()
	waitFor(t, 8*time.Second, func() bool { return !v.Connected() })
	resp := apiCall(t, root, "POST", base+"/api/v1/visitor/login", adminToken, map[string]any{
		"username": "admin", "password": "test-password-123", "host_id": rawHost, "token": rawToken,
	})
	if resp["code"] != float64(protocol.ErrClientOffline) {
		t.Fatalf("expected ErrClientOffline while agent is offline, got %+v", resp)
	}

	// Controlled end returns: visitor automatically reconnects.
	a2 := makeAgent()
	a2.Start()
	defer a2.Stop()
	waitFor(t, 8*time.Second, func() bool { return v.Connected() })
	body, err := httpGetPlain(t, v.LocalAddrs()[0], 3*time.Second)
	if err != nil || body != "HELLO-FROM-INTRANET" {
		t.Fatalf("traffic after agent recovery failed: body=%q err=%v", body, err)
	}
}

// cuttableProxy forwards an opaque TCP stream (TLS passes through untouched)
// and can sever only the agent-facing leg while keeping the server-facing leg
// open, simulating a half-open link where the server still lists the agent
// online but no traffic can reach it.
type proxyPair struct {
	agent net.Conn
	srv   net.Conn
}

type cuttableProxy struct {
	ln     net.Listener
	target string
	mu     sync.Mutex
	block  bool
	pairs  []proxyPair
}

func newCuttableProxy(t *testing.T, target string) *cuttableProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &cuttableProxy{ln: ln, target: target}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			blocked := p.block
			p.mu.Unlock()
			if blocked {
				_ = c.Close()
				continue
			}
			s, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			p.mu.Lock()
			p.pairs = append(p.pairs, proxyPair{agent: c, srv: s})
			p.mu.Unlock()
			// Do not propagate EOF to the peer: severing one leg must leave
			// the other leg open to reproduce a half-open connection.
			go func() { _, _ = io.Copy(s, c) }()
			go func() { _, _ = io.Copy(c, s) }()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		p.mu.Lock()
		for _, pr := range p.pairs {
			_ = pr.agent.Close()
			_ = pr.srv.Close()
		}
		p.mu.Unlock()
	})
	return p
}

func (p *cuttableProxy) addr() string { return p.ln.Addr().String() }

func (p *cuttableProxy) cutAgentLink() {
	p.mu.Lock()
	p.block = true
	for _, pr := range p.pairs {
		_ = pr.agent.Close()
	}
	p.pairs = nil
	p.mu.Unlock()
}

func (p *cuttableProxy) resume() {
	p.mu.Lock()
	p.block = false
	p.mu.Unlock()
}

// TestHalfOpenAgentTriggersVisitorReconnect verifies that when the agent link
// goes half-open (server still thinks the agent is online, visitor control
// channel still alive, but no data reaches the agent), the visitor detects the
// dead data plane, drops its "connected" state and recovers automatically
// without requiring a manual disconnect/connect cycle.
func TestHalfOpenAgentTriggersVisitorReconnect(t *testing.T) {
	const hb = 5 * time.Second
	s, certFile, root := startServerWith(t, func(cfg *server.Config) {
		cfg.HeartbeatInterval = hb
	})
	base := "https://" + s.Addr()
	login := dataMap(t, apiCall(t, root, "POST", base+"/api/v1/auth/login", "", map[string]string{
		"username": "admin", "password": "test-password-123",
	}))
	adminToken := login["access_token"].(string)
	rawHost := "HOST-E2E5-0001-0002-0003"
	rawToken := "tkn_e2e_half_open"
	targetIP, targetPort := makeTargetServer(t)

	proxy := newCuttableProxy(t, s.Addr())
	agentCfg := &agent.Config{}
	agentCfg.Server.Address = "https://" + proxy.addr()
	agentCfg.Server.CACert = certFile
	agentCfg.Client.HostID = rawHost
	agentCfg.Client.Token = rawToken
	agentCfg.Client.Name = "half-open-agent"
	agentCfg.Client.HeartbeatInterval = hb
	agentCfg.Client.ReconnectMin = 200 * time.Millisecond
	agentCfg.Client.ReconnectMax = time.Second
	agentCfg.Routes = []protocol.Route{
		{Name: "lan", CIDR: "127.0.0.0/8", PortPolicy: "all", Enabled: true},
	}
	a, err := agent.New(agentCfg)
	if err != nil {
		t.Fatal(err)
	}
	a.Start()
	defer a.Stop()
	waitFor(t, 8*time.Second, func() bool { return a.Connected() })
	clientID := a.ClientID()

	visitorCfg := &visitor.Config{}
	visitorCfg.Server.Address = base
	t.Setenv("TUNNEL_CA_FILE", certFile)
	visitorCfg.Auth.Username = "admin"
	visitorCfg.Auth.Password = "test-password-123"
	visitorCfg.Auth.HostID = rawHost
	visitorCfg.Auth.Token = rawToken
	visitorCfg.Mode = "local_listen"
	visitorCfg.HeartbeatInterval = hb
	visitorCfg.LocalListeners = []visitor.LocalListener{{
		Listen: "127.0.0.1:0", Target: fmt.Sprintf("%s:%d", targetIP, targetPort),
	}}
	v, err := visitor.New(visitorCfg)
	if err != nil {
		t.Fatal(err)
	}
	visitorLog := &syncBuffer{}
	v.SetLogger(slog.New(slog.NewTextHandler(visitorLog, nil)))
	if err := v.Start(); err != nil {
		t.Fatal(err)
	}
	defer v.Stop()
	waitFor(t, 8*time.Second, func() bool { return v.Connected() })
	addr := v.LocalAddrs()[0]
	if body, err := httpGetPlain(t, addr, 3*time.Second); err != nil || body != "HELLO-FROM-INTRANET" {
		t.Fatalf("initial traffic failed: body=%q err=%v", body, err)
	}

	// Sever only the agent-facing TCP leg; server's agent session and the
	// visitor's WSS session remain open at this instant.
	proxy.cutAgentLink()
	// The next business request must fail and force the visitor to abandon its
	// stale "connected" state instead of staying online forever.
	waitFor(t, 30*time.Second, func() bool {
		_, _ = httpGetPlain(t, addr, 3*time.Second)
		return !v.Connected()
	})
	if !strings.Contains(visitorLog.String(), "立即重连") {
		t.Fatalf("visitor did not trigger data-plane reconnect:/n%s", visitorLog.String())
	}
	// The server should also retire the dead agent session rather than
	// continuing to report the controlled end as online.
	waitFor(t, 30*time.Second, func() bool {
		resp := apiCall(t, root, "GET", base+"/api/v1/clients", adminToken, nil)
		list, ok := resp["data"].([]any)
		if !ok {
			return false
		}
		for _, item := range list {
			c := item.(map[string]any)
			if c["id"] == float64(clientID) {
				return c["status"] == "offline"
			}
		}
		return false
	})

	proxy.resume()
	waitFor(t, 30*time.Second, func() bool { return a.Connected() && v.Connected() })
	body, err := httpGetPlain(t, addr, 5*time.Second)
	if err != nil || body != "HELLO-FROM-INTRANET" {
		t.Fatalf("traffic after automatic recovery failed: body=%q err=%v", body, err)
	}
}

// TestVisitorToAgentFileTransfer covers the full visitor -> server -> agent
// file push: multi-chunk streaming, SHA-256 verification, non-overwriting
// collision names, safe filename sanitization and the agent size limit.
func TestVisitorToAgentFileTransfer(t *testing.T) {
	s, certFile, _ := startServer(t)
	base := "https://" + s.Addr()
	rawHost := "HOST-E2E6-0001-0002-0003"
	rawToken := "tkn_e2e_file_transfer"
	recvDir := filepath.Join(t.TempDir(), "received")

	agentCfg := &agent.Config{}
	agentCfg.Server.Address = base
	agentCfg.Server.CACert = certFile
	agentCfg.Client.HostID = rawHost
	agentCfg.Client.Token = rawToken
	agentCfg.Client.Name = "e2e-file-agent"
	agentCfg.FileTransfer.ReceiveDir = recvDir
	agentCfg.FileTransfer.MaxFileSize = 4 << 20
	a, err := agent.New(agentCfg)
	if err != nil {
		t.Fatal(err)
	}
	a.Start()
	defer a.Stop()
	waitFor(t, 10*time.Second, func() bool { return a.ClientID() != 0 })

	visitorCfg := &visitor.Config{}
	visitorCfg.Server.Address = base
	t.Setenv("TUNNEL_CA_FILE", certFile)
	visitorCfg.Auth.Username = "admin"
	visitorCfg.Auth.Password = "test-password-123"
	visitorCfg.Auth.HostID = rawHost
	visitorCfg.Auth.Token = rawToken
	visitorCfg.Mode = "local_listen"
	v, err := visitor.New(visitorCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Start(); err != nil {
		t.Fatal(err)
	}
	defer v.Stop()
	waitFor(t, 10*time.Second, v.Connected)

	srcDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "report 2026.bin")
	data := make([]byte, 3<<20+123)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(data)
	wantHex := hex.EncodeToString(wantSum[:])

	var maxSent int64
	var progressCalls int
	res, err := v.SendFilePath(context.Background(), srcPath, func(p visitor.FileTransferProgress) {
		progressCalls++
		if p.BytesSent > maxSent {
			maxSent = p.BytesSent
		}
		if p.BytesSent < 0 || p.BytesSent > p.FileSize {
			t.Errorf("progress out of range: %+v", p)
		}
	})
	if err != nil {
		t.Fatalf("SendFilePath failed: %v", err)
	}
	if res.FileName != "report 2026.bin" || res.FileSize != int64(len(data)) || res.SHA256 != wantHex {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Transport != "p2p" {
		t.Fatalf("expected direct P2P transport for first transfer, got %q", res.Transport)
	}
	wantPath := filepath.Join(recvDir, "report 2026.bin")
	if res.SavedPath != wantPath {
		t.Fatalf("saved path = %q, want %q", res.SavedPath, wantPath)
	}
	if maxSent != int64(len(data)) || progressCalls < 2 {
		t.Fatalf("progress not reported to completion: max=%d calls=%d", maxSent, progressCalls)
	}
	got, err := os.ReadFile(wantPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("received file content differs from source")
	}

	// A second file with the same name must not overwrite the first one.
	res2, err := v.SendFilePath(context.Background(), srcPath, nil)
	if err != nil {
		t.Fatalf("second SendFilePath failed: %v", err)
	}
	wantPath2 := filepath.Join(recvDir, "report 2026 (1).bin")
	if res2.SavedPath != wantPath2 {
		t.Fatalf("collision saved path = %q, want %q", res2.SavedPath, wantPath2)
	}
	if got, _ := os.ReadFile(wantPath); !bytes.Equal(got, data) {
		t.Fatal("existing file was modified by collision transfer")
	}
	if got, _ := os.ReadFile(wantPath2); !bytes.Equal(got, data) {
		t.Fatal("collision copy content differs from source")
	}

	// Path traversal components must be stripped by the receiver.
	traversal, err := v.SendFile(context.Background(), bytes.NewReader([]byte("safe")), `..\..\evil.txt`, 4, nil)
	if err != nil {
		t.Fatalf("sanitized-name transfer failed: %v", err)
	}
	if traversal.SavedPath != filepath.Join(recvDir, "evil.txt") {
		t.Fatalf("traversal was not contained: %q", traversal.SavedPath)
	}

	// Oversized files are rejected with ErrFileTooLarge and leave no temp file.
	tooBig := bytes.Repeat([]byte("x"), int(agentCfg.FileTransfer.MaxFileSize)+1)
	_, err = v.SendFile(context.Background(), bytes.NewReader(tooBig), "big.bin", int64(len(tooBig)), nil)
	var fe *visitor.FileTransferError
	if !errors.As(err, &fe) || fe.Code != protocol.ErrFileTooLarge {
		t.Fatalf("expected ErrFileTooLarge, got %v", err)
	}

	// Cancelling mid-transfer must stop the stream and leave no partial file.
	slow := &slowReader{data: bytes.Repeat([]byte("z"), 2<<20), chunk: 64 << 10, delay: 5 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		_, sendErr := v.SendFile(ctx, slow, "cancel.bin", int64(len(slow.data)), func(p visitor.FileTransferProgress) {
			if p.BytesSent > 0 {
				select {
				case started <- struct{}{}:
				default:
				}
			}
		})
		done <- sendErr
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("transfer did not start")
	}
	cancel()
	select {
	case sendErr := <-done:
		if !errors.Is(sendErr, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", sendErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled transfer did not return")
	}

	entries, err := os.ReadDir(recvDir)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool {
		entries, err = os.ReadDir(recvDir)
		if err != nil || len(entries) != 3 {
			return false
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".part") || e.Name() == "cancel.bin" {
				return false
			}
		}
		return true
	})
	if len(entries) != 3 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("unexpected receive directory entries: %v", names)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".part") {
			t.Fatalf("leftover temp file: %s", e.Name())
		}
	}
}

// TestP2PFileTransferDirectAndFallback verifies that file transfer prefers the
// direct visitor -> agent P2P path (server audit shows a P2P result and no
// relayed file stream), and transparently falls back to the server relay when
// P2P is disabled on the agent, visitor or server.
func TestP2PFileTransferDirectAndFallback(t *testing.T) {
	run := func(t *testing.T, agentP2P, visitorP2P bool, serverP2P bool, wantTransport string) {
		t.Helper()
		s, certFile, _ := startServerWith(t, func(cfg *server.Config) {
			cfg.P2PEnabled = serverP2P
		})
		base := "https://" + s.Addr()
		rawHost := "HOST-E2F1-0001-0002-0003"
		rawToken := "tkn_e2e_p2p_transfer"
		recvDir := filepath.Join(t.TempDir(), "received")

		agentCfg := &agent.Config{}
		agentCfg.Server.Address = base
		agentCfg.Server.CACert = certFile
		agentCfg.Client.HostID = rawHost
		agentCfg.Client.Token = rawToken
		agentCfg.Client.Name = "e2e-p2p-agent"
		agentCfg.FileTransfer.ReceiveDir = recvDir
		agentCfg.FileTransfer.MaxFileSize = 8 << 20
		agentCfg.P2P.Enabled = &agentP2P
		a, err := agent.New(agentCfg)
		if err != nil {
			t.Fatal(err)
		}
		a.Start()
		defer a.Stop()
		waitFor(t, 10*time.Second, func() bool { return a.ClientID() != 0 })
		if agentP2P {
			waitFor(t, 5*time.Second, func() bool { return a.P2PListenAddr() != "" })
		}

		visitorCfg := &visitor.Config{}
		visitorCfg.Server.Address = base
		t.Setenv("TUNNEL_CA_FILE", certFile)
		visitorCfg.Auth.Username = "admin"
		visitorCfg.Auth.Password = "test-password-123"
		visitorCfg.Auth.HostID = rawHost
		visitorCfg.Auth.Token = rawToken
		visitorCfg.Mode = "local_listen"
		visitorCfg.P2P.Enabled = &visitorP2P
		v, err := visitor.New(visitorCfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.Start(); err != nil {
			t.Fatal(err)
		}
		defer v.Stop()
		waitFor(t, 10*time.Second, v.Connected)

		data := make([]byte, 1234567)
		if _, err := rand.Read(data); err != nil {
			t.Fatal(err)
		}
		srcPath := filepath.Join(t.TempDir(), "p2p.bin")
		if err := os.WriteFile(srcPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := v.SendFilePath(context.Background(), srcPath, nil)
		if err != nil {
			t.Fatalf("SendFilePath failed: %v", err)
		}
		if res.Transport != wantTransport {
			t.Fatalf("transport = %q, want %q", res.Transport, wantTransport)
		}
		got, err := os.ReadFile(res.SavedPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatal("received file content mismatch")
		}

		size := int64(len(data))
		if wantTransport == "p2p" {
			waitFor(t, 5*time.Second, func() bool {
				entries, err := s.Store().ListAudit(200)
				if err != nil {
					return false
				}
				gotResult := false
				for _, e := range entries {
					if e.Action == "stream_close" && e.AccessMode.String == "file_transfer" && e.BytesIn >= size {
						t.Fatalf("P2P transfer unexpectedly relayed through server: %+v", e)
					}
					if e.Action == "p2p_result" && e.AccessMode.String == "file_transfer_p2p" &&
						e.Result == "allow" && e.BytesIn == size {
						gotResult = true
					}
				}
				return gotResult
			})
		} else {
			waitFor(t, 5*time.Second, func() bool {
				entries, err := s.Store().ListAudit(200)
				if err != nil {
					return false
				}
				for _, e := range entries {
					if e.Action == "stream_close" && e.AccessMode.String == "file_transfer" && e.BytesIn >= size {
						return true
					}
				}
				return false
			})
		}
	}

	t.Run("direct_p2p", func(t *testing.T) { run(t, true, true, true, "p2p") })
	t.Run("fallback_agent_disabled", func(t *testing.T) { run(t, false, true, true, "relay") })
	t.Run("fallback_visitor_disabled", func(t *testing.T) { run(t, true, false, true, "relay") })
	t.Run("fallback_server_disabled", func(t *testing.T) { run(t, true, true, false, "relay") })
}

type slowReader struct {
	data  []byte
	chunk int
	delay time.Duration
}

func (r *slowReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := r.chunk
	if n > len(p) {
		n = len(p)
	}
	if n > len(r.data) {
		n = len(r.data)
	}
	copy(p, r.data[:n])
	r.data = r.data[n:]
	time.Sleep(r.delay)
	return n, nil
}
