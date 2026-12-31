//go:build !windows

package ipc

import (
	"fmt"
	"log/slog"
)

type pipeConn struct{}

func (pipeConn) Close() error                   { return nil }
func (pipeConn) writeJSON(any) error            { return fmt.Errorf("visitor IPC is Windows-only") }
func (pipeConn) readJSON(any) error             { return fmt.Errorf("visitor IPC is Windows-only") }

// Dial is only available on Windows, where the privileged visitor service runs.
func Dial() (*Client, error) {
	return nil, fmt.Errorf("visitor IPC named pipe is Windows-only")
}

// IsTransientPipeError is only meaningful on Windows.
func IsTransientPipeError(error) bool { return false }

// Serve is only available on Windows.
func Serve(handler func(Request) Response, stop <-chan struct{}, logger *slog.Logger) error {
	<-stop
	return nil
}
