package server_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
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

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"golang.zx2c4.com/wireguard/tun"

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
func (f *fakeTUN) Close() error { select { case <-f.closed: default: close(f.closed) }; return nil }
func (f *fakeTUN) Name() (string, error)                  { return "tun-test", nil }
func (f *fakeTUN) File() *os.File                         { return nil }
func (f *fakeTUN) Events() <-chan tun.Event               { return nil }
func (f *fakeTUN) MTU() (int, error)                      { return 1420, nil }
func (f *fakeTUN) BatchSize() int                         { return 1 }

var _ tun.Device = (*fakeTUN)(nil)

func TestEndToEndPublicPortAndHostProxy(t *testing.T) {
	s, certFile, root := startServer(t)
	base := "https://" + s.Addr()
	login := dataMap(t, apiCall(t, root, "POST", base+"/api/v1/auth/login", "", map[string]string{
		"username": "admin", "password": "test-password-123",
	}))
	adminToken := login["access_token"].(string)

	// The Agent chooses its own pairing token and reports it on login; no
	// admin-issued token is needed.
	rawToken := "tkn_e2e_agent_self_reported"

	targetIP, targetPort := makeTargetServer(t)
	agentCfg := &agent.Config{}
	agentCfg.Server.Address = base
	agentCfg.Server.CACert = certFile
	agentCfg.Auth.Username = "admin"
	agentCfg.Auth.Password = "test-password-123"
	agentCfg.Auth.Token = rawToken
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
	ep                 *channel.Endpoint
	out                <-chan []byte
	src, dst           netip.Addr
	sport, dport       uint16
	seq, ack           uint32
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

// TestAgentSelfReportedTokenPairing verifies the full self-service pairing
// model: the Agent reports its own token and appears online in the admin
// client list; a second Agent with the same token is rejected (first-come,
// first-served); and any authenticated user can pair to it via visitor login
// using only that token.
func TestAgentSelfReportedTokenPairing(t *testing.T) {
	s, certFile, root := startServer(t)
	base := "https://" + s.Addr()
	login := dataMap(t, apiCall(t, root, "POST", base+"/api/v1/auth/login", "", map[string]string{
		"username": "admin", "password": "test-password-123",
	}))
	adminToken := login["access_token"].(string)
	rawToken := "tkn_gui_self_reported_1"

	newAgent := func(name, token string) *agent.Agent {
		cfg := &agent.Config{}
		cfg.Server.Address = base
		cfg.Server.CACert = certFile
		cfg.Auth.Username = "admin"
		cfg.Auth.Password = "test-password-123"
		cfg.Auth.Token = token
		cfg.Client.Name = name
		a, err := agent.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	// Agent reports its own token: connected and visible in /api/v1/clients.
	good := newAgent("gui-agent", rawToken)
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
		return c["name"] == "gui-agent" && c["status"] == "online" && ok && tid["Valid"] == true
	})

	// Duplicate token from another client is rejected (first-come-first-served).
	dup := newAgent("gui-agent-2", rawToken)
	dup.Start()
	defer dup.Stop()
	if err := dup.WaitConnected(6 * time.Second); err == nil || !strings.Contains(err.Error(), "占用") {
		t.Fatalf("expected duplicate token rejection, got: %v", err)
	}

	// Another authenticated user can visit the same controlled end with the token.
	apiCall(t, root, "POST", base+"/api/v1/users", adminToken, map[string]any{
		"username": "alice", "password": "otherpass123", "role": "user",
	})
	alice := dataMap(t, apiCall(t, root, "POST", base+"/api/v1/auth/login", "", map[string]string{
		"username": "alice", "password": "otherpass123",
	}))
	vis := dataMap(t, apiCall(t, root, "POST", base+"/api/v1/visitor/login", alice["access_token"].(string), map[string]any{
		"username": "alice", "password": "otherpass123", "token": rawToken,
	}))
	if uint32(vis["client_id"].(float64)) != good.ClientID() {
		t.Fatalf("visitor paired to wrong client: %+v", vis)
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
	rawToken := "tkn_e2e_reconnect"

	targetIP, targetPort := makeTargetServer(t)
	agentCfg := &agent.Config{}
	agentCfg.Server.Address = base
	agentCfg.Server.CACert = certFile
	agentCfg.Auth.Username = "admin"
	agentCfg.Auth.Password = "test-password-123"
	agentCfg.Auth.Token = rawToken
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
	rawToken := "tkn_e2e_offline_status"

	targetIP, targetPort := makeTargetServer(t)
	makeAgent := func() *agent.Agent {
		cfg := &agent.Config{}
		cfg.Server.Address = base
		cfg.Server.CACert = certFile
		cfg.Auth.Username = "admin"
		cfg.Auth.Password = "test-password-123"
		cfg.Auth.Token = rawToken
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
		"username": "admin", "password": "test-password-123", "token": rawToken,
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
	rawToken := "tkn_e2e_half_open"
	targetIP, targetPort := makeTargetServer(t)

	proxy := newCuttableProxy(t, s.Addr())
	agentCfg := &agent.Config{}
	agentCfg.Server.Address = "https://" + proxy.addr()
	agentCfg.Server.CACert = certFile
	agentCfg.Auth.Username = "admin"
	agentCfg.Auth.Password = "test-password-123"
	agentCfg.Auth.Token = rawToken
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
