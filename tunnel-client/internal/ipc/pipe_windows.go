//go:build windows

package ipc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pipeBufferSize = 64 * 1024
	frameChunkSize = 4096
)

type pipeConn struct {
	h   windows.Handle
	buf []byte
}

func (p *pipeConn) Close() error { return windows.CloseHandle(p.h) }

func (p *pipeConn) writeJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	for len(b) > 0 {
		written, err := windows.Write(p.h, b)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		b = b[written:]
	}
	return nil
}

// readFrame reads one newline-delimited JSON frame from the pipe, bounded by
// maxFrame so an unauthenticated caller cannot force unbounded allocation.
func (p *pipeConn) readFrame() ([]byte, error) {
	var frame []byte
	for {
		if i := bytes.IndexByte(p.buf, '\n'); i >= 0 {
			frame = append(frame, p.buf[:i]...)
			p.buf = p.buf[i+1:]
			break
		}
		frame = append(frame, p.buf...)
		p.buf = nil
		if len(frame) > maxFrame {
			return nil, fmt.Errorf("IPC frame exceeds %d bytes", maxFrame)
		}
		chunk := make([]byte, frameChunkSize)
		n, err := windows.Read(p.h, chunk)
		if n > 0 {
			p.buf = chunk[:n]
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			if len(frame) == 0 {
				return nil, io.EOF
			}
			break
		}
	}
	if len(frame) > maxFrame {
		return nil, fmt.Errorf("IPC frame exceeds %d bytes", maxFrame)
	}
	return frame, nil
}

func (p *pipeConn) readJSON(v any) error {
	frame, err := p.readFrame()
	if err != nil {
		return err
	}
	return json.Unmarshal(frame, v)
}

func (p *pipeConn) readRequest() (Request, error) {
	var req Request
	frame, err := p.readFrame()
	if err != nil {
		return req, err
	}
	if err := json.Unmarshal(frame, &req); err != nil {
		return req, err
	}
	return req, nil
}

// Dial connects to the privileged visitor service's named pipe.
func Dial() (*Client, error) { return dial(PipeName) }

func dial(name string) (*Client, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	for i := 0; i < 100; i++ {
		h, err := windows.CreateFile(p,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0, nil, windows.OPEN_EXISTING, 0, 0)
		if err == nil {
			return &Client{conn: pipeConn{h: h}}, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || i == 99 {
			return nil, fmt.Errorf("open visitor service pipe %s: %w", name, err)
		}
		// Another caller momentarily holds the only pipe instance; retry while
		// the server creates the next one instead of failing immediately.
		time.Sleep(10 * time.Millisecond)
	}
	return nil, fmt.Errorf("open visitor service pipe %s: %w", name, windows.ERROR_PIPE_BUSY)
}

// IsTransientPipeError reports whether a failure is caused by the privileged
// service restarting or a pipe instance closing mid-call (ERROR_NO_DATA,
// ERROR_BROKEN_PIPE, etc.). Callers can retry or show a friendly "starting up"
// message instead of a raw Windows error.
func IsTransientPipeError(err error) bool {
	for _, code := range []windows.Errno{
		windows.ERROR_NO_DATA,
		windows.ERROR_BROKEN_PIPE,
		windows.ERROR_PIPE_NOT_CONNECTED,
		windows.ERROR_PIPE_BUSY,
		windows.ERROR_FILE_NOT_FOUND,
	} {
		if errors.Is(err, code) {
			return true
		}
	}
	return false
}

var (
	advapi32                       = windows.NewLazySystemDLL("advapi32.dll")
	procImpersonateNamedPipeClient = advapi32.NewProc("ImpersonateNamedPipeClient")
)

func impersonateNamedPipeClient(h windows.Handle) error {
	r1, _, e1 := procImpersonateNamedPipeClient.Call(uintptr(h))
	if r1 == 0 {
		return e1
	}
	return nil
}

// verifyCaller accepts only tokens from the active console (interactive) session
// and returns a duplicate impersonation token for the caller. It must be called
// after the server has read data from the pipe, otherwise
// ImpersonateNamedPipeClient fails with ERROR_CANNOT_IMPERSONATE (1368).
func verifyCaller(h windows.Handle) (windows.Token, error) {
	if err := impersonateNamedPipeClient(h); err != nil {
		return 0, fmt.Errorf("impersonate named pipe client: %w", err)
	}
	defer func() { _ = windows.RevertToSelf() }()
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, false, &tok); err != nil {
		return 0, fmt.Errorf("open impersonation token: %w", err)
	}
	defer tok.Close()
	var sessionID uint32
	var ret uint32
	if err := windows.GetTokenInformation(tok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&sessionID)), 4, &ret); err != nil {
		return 0, fmt.Errorf("query token session id: %w", err)
	}
	console := windows.WTSGetActiveConsoleSessionId()
	if console != 0xFFFFFFFF && sessionID != console {
		return 0, fmt.Errorf("caller session %d does not match active console session %d", sessionID, console)
	}
	var dup windows.Token
	if err := windows.DuplicateTokenEx(tok, windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE|windows.TOKEN_IMPERSONATE,
		nil, windows.SecurityImpersonation, windows.TokenImpersonation, &dup); err != nil {
		return 0, fmt.Errorf("duplicate caller token: %w", err)
	}
	return dup, nil
}

// openFileAsToken opens path under the caller's impersonation token. The OS
// thread is locked so Go cannot move the goroutine between SetThreadToken and
// RevertToSelf. This prevents the LocalSystem service from being used to read
// files the interactive user cannot access.
func openFileAsToken(tok windows.Token, path string) (*os.File, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.SetThreadToken(nil, tok); err != nil {
		return nil, fmt.Errorf("impersonate caller: %w", err)
	}
	defer func() { _ = windows.RevertToSelf() }()
	return os.Open(path)
}

// Serve listens on the restricted named pipe and dispatches JSON-line requests.
// Each connection runs in its own goroutine until the client disconnects or stop is closed.
func Serve(handler func(Request, FileOpener) Response, stop <-chan struct{}, logger *slog.Logger) error {
	return serve(PipeName, handler, stop, logger)
}

func serve(name string, handler func(Request, FileOpener) Response, stop <-chan struct{}, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(PipeSDDL)
	if err != nil {
		return fmt.Errorf("pipe SDDL: %w", err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	for {
		select {
		case <-stop:
			return nil
		default:
		}
		h, err := windows.CreateNamedPipe(p,
			windows.PIPE_ACCESS_DUPLEX,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
			windows.PIPE_UNLIMITED_INSTANCES,
			pipeBufferSize, pipeBufferSize, 0, sa)
		if err != nil {
			return fmt.Errorf("create named pipe %s: %w", name, err)
		}
		err = windows.ConnectNamedPipe(h, nil)
		if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			_ = windows.CloseHandle(h)
			if errors.Is(err, windows.ERROR_NO_DATA) {
				continue
			}
			select {
			case <-stop:
				return nil
			default:
			}
			return fmt.Errorf("connect named pipe: %w", err)
		}
		go func(h windows.Handle) {
			conn := pipeConn{h: h}
			defer func() {
				_ = windows.DisconnectNamedPipe(h)
				_ = windows.CloseHandle(h)
			}()
			// ImpersonateNamedPipeClient requires at least one byte to have
			// been read from the pipe since the client connected. Read the
			// first (size-bounded) request before verifying the caller token.
			req, err := conn.readRequest()
			if err != nil {
				if !errors.Is(err, io.EOF) {
					logger.Warn("read IPC request failed", "err", err)
				}
				return
			}
			caller, err := verifyCaller(h)
			if err != nil {
				logger.Warn("reject IPC caller", "err", err)
				return
			}
			defer caller.Close()
			openFile := FileOpener(func(path string) (*os.File, error) {
				return openFileAsToken(caller, path)
			})
			if err := conn.writeJSON(handler(req, openFile)); err != nil {
				return
			}
			for {
				req, err := conn.readRequest()
				if err != nil {
					return
				}
				if err := conn.writeJSON(handler(req, openFile)); err != nil {
					return
				}
			}
		}(h)
	}
}
