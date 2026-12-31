package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tunnel-client/internal/protocol"
)

func TestSanitizeFileName(t *testing.T) {
	good := map[string]string{
		"report.bin":          "report.bin",
		`..\..\evil.txt`:      "evil.txt",
		"a/b/c.txt":           "c.txt",
		"CON.txt":             "_CON.txt",
		"lpt1":                "_lpt1",
		"  trailing. . ":      "trailing",
		"bad<name>:\"|?*.txt": "bad_name______.txt",
	}
	for in, want := range good {
		got, err := sanitizeFileName(in)
		if err != nil {
			t.Fatalf("sanitizeFileName(%q) error: %v", in, err)
		}
		if got != want {
			t.Fatalf("sanitizeFileName(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{"", ".", "..", "a/..", "/"} {
		if got, err := sanitizeFileName(in); err == nil {
			t.Fatalf("sanitizeFileName(%q) = %q, want error", in, got)
		}
	}
	long, err := sanitizeFileName(strings.Repeat("a", 300) + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	if len([]rune(long)) > maxReceiveNameRunes || !strings.HasSuffix(long, ".txt") {
		t.Fatalf("long name not truncated safely: len=%d name=%q", len([]rune(long)), long)
	}
}

func TestCommitReceivedFileNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "doc.txt")
	if err := os.WriteFile(existing, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	newTmp := func(content string) string {
		f, err := os.CreateTemp(dir, ".tunnel-fly-*.part")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(content); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		return f.Name()
	}
	first, err := commitReceivedFile(dir, "doc.txt", newTmp("new-1"))
	if err != nil {
		t.Fatal(err)
	}
	if first != filepath.Join(dir, "doc (1).txt") {
		t.Fatalf("first collision = %q", first)
	}
	second, err := commitReceivedFile(dir, "doc.txt", newTmp("new-2"))
	if err != nil {
		t.Fatal(err)
	}
	if second != filepath.Join(dir, "doc (2).txt") {
		t.Fatalf("second collision = %q", second)
	}
	if b, _ := os.ReadFile(existing); string(b) != "old" {
		t.Fatalf("existing file overwritten: %q", b)
	}
	if b, _ := os.ReadFile(first); string(b) != "new-1" {
		t.Fatalf("first copy content = %q", b)
	}
	if b, _ := os.ReadFile(second); string(b) != "new-2" {
		t.Fatalf("second copy content = %q", b)
	}
	for _, p := range []string{existing, first, second} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("missing committed file %s: %v", p, err)
		}
	}
}

func TestHandleFileTransferRejectsChecksumMismatchAndCleansTemp(t *testing.T) {
	cfg := &Config{}
	cfg.Server.Address = "wss://127.0.0.1:8443"
	cfg.Client.HostID = "HOST-1111-2222-3333-4444"
	cfg.Client.Token = "tkn_test_agent_token"
	dir := t.TempDir()
	cfg.FileTransfer.ReceiveDir = dir
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		a.handleFileTransfer(server, &protocol.StreamHeader{RequestID: 1})
	}()

	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if err := protocol.WriteMessage(client, protocol.Message{
		Type: "FILE_OFFER", TransferID: "t1", FileName: "x.txt", FileSize: 5,
	}); err != nil {
		t.Fatal(err)
	}
	msg, err := protocol.ReadMessage(client)
	if err != nil || msg.Type != "FILE_ACCEPT" {
		t.Fatalf("expected FILE_ACCEPT, got %+v err=%v", msg, err)
	}
	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	// Deliberately send the hash of different content.
	badSum := sha256.Sum256([]byte("world"))
	if err := protocol.WriteMessage(client, protocol.Message{
		Type: "FILE_COMPLETE", TransferID: "t1", SHA256: hex.EncodeToString(badSum[:]),
	}); err != nil {
		t.Fatal(err)
	}
	res, err := protocol.ReadMessage(client)
	if err != nil {
		t.Fatal(err)
	}
	if res.Type != "FILE_RESULT" || res.Code != protocol.ErrFileChecksum {
		t.Fatalf("expected checksum failure, got %+v", res)
	}
	_ = client.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		entries, err := os.ReadDir(dir)
		if err == nil && len(entries) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("temp file not cleaned up: %v (err=%v)", entries, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestFileTransferDisabledByConfig(t *testing.T) {
	disabled := false
	cfg := &Config{}
	cfg.Server.Address = "wss://127.0.0.1:8443"
	cfg.Client.HostID = "HOST-1111-2222-3333-4444"
	cfg.Client.Token = "tkn_test_agent_token"
	cfg.FileTransfer.Enabled = &disabled
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if a.fileTransfer.IsEnabled() {
		t.Fatal("expected file transfer to be disabled")
	}
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		a.handleStream(server)
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	h := protocol.StreamHeader{Protocol: protocol.ProtoFileTransfer, Flags: protocol.FlagFileTransfer, RequestID: 7}
	if err := h.WriteHeader(client); err != nil {
		t.Fatal(err)
	}
	code, err := protocol.ReadAck(client)
	if err != nil {
		t.Fatal(err)
	}
	if code != protocol.ErrFileDisabled {
		t.Fatalf("expected ErrFileDisabled, got %d", code)
	}
}
