//go:build windows

package ipc

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func startTestPipe(t *testing.T, handler func(Request, FileOpener) Response, logger *slog.Logger) string {
	t.Helper()
	name := fmt.Sprintf(`\\.\pipe\tunnel-fly-ipc-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- serve(name, handler, stop, logger) }()
	t.Cleanup(func() {
		close(stop)
		// Wake the blocking ConnectNamedPipe so the server goroutine can exit.
		if c, err := dial(name); err == nil {
			_ = c.Close()
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	})
	// Wait for the pipe instance to be created.
	for i := 0; i < 50; i++ {
		c, err := dial(name)
		if err == nil {
			_ = c.Close()
			return name
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("test named pipe did not become ready")
	return ""
}

// A probe connection that opens and closes the pipe without writing must not
// trigger the "impersonate named pipe client" rejection, and the server must
// stay healthy for subsequent real requests.
func TestServeImpersonatesAfterReadingFirstRequest(t *testing.T) {
	var warnings bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&warnings, nil))
	name := startTestPipe(t, func(req Request, _ FileOpener) Response {
		return Response{OK: true, Message: "action:" + req.Action}
	}, logger)

	// Mimic InstallService's readiness probe: connect and close without writing.
	probe, err := dial(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}

	c, err := dial(name)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, action := range []string{"status", "routes"} {
		resp, err := c.Call(Request{Action: action})
		if err != nil {
			t.Fatalf("Call(%s) failed: %v", action, err)
		}
		if !resp.OK || resp.Message != "action:"+action {
			t.Fatalf("unexpected response for %s: %+v", action, resp)
		}
	}
	if strings.Contains(warnings.String(), "reject IPC caller") {
		t.Fatalf("caller was rejected: %s", warnings.String())
	}
}

func TestPipeConnReadFrameBounded(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()

	conn := pipeConn{h: windows.Handle(r.Fd())}
	// Oversized frame without newline must be rejected before unbounded allocation.
	go func() {
		_, _ = w.Write(bytes.Repeat([]byte("a"), maxFrame+2))
		_ = w.Close()
	}()
	if _, err := conn.readFrame(); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversized frame error, got %v", err)
	}
}

func TestServeFileOpenerUsesCallerToken(t *testing.T) {
	sample := filepath.Join(t.TempDir(), "sample.txt")
	if err := os.WriteFile(sample, []byte("hello-from-user"), 0o600); err != nil {
		t.Fatal(err)
	}
	name := startTestPipe(t, func(req Request, openFile FileOpener) Response {
		f, err := openFile(req.Path)
		if err != nil {
			return Response{OK: false, Message: err.Error()}
		}
		defer f.Close()
		b, err := io.ReadAll(f)
		if err != nil {
			return Response{OK: false, Message: err.Error()}
		}
		return Response{OK: true, Message: string(b)}
	}, slog.Default())

	c, err := dial(name)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	resp, err := c.Call(Request{Action: "send_file", Path: sample})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Message != "hello-from-user" {
		t.Fatalf("open as caller failed: %+v", resp)
	}
}
