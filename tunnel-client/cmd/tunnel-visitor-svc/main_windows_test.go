//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tunnel-client/internal/ipc"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("invalid handle") }

// In a Windows service os.Stderr is an invalid handle. logTee must still
// record log lines in the IPC ring buffer (for the GUI's "实时日志" tab) and
// in the fallback file, even when writing to console fails.
func TestLogTeeRecordsLogsWhenConsoleFails(t *testing.T) {
	sink := ipc.NewLogSink(100)
	logFile := filepath.Join(t.TempDir(), "visitor-service.log")
	tee := &logTee{sink: sink, console: failingWriter{}, file: logFile}

	line := "time=2026-12-31T13:45:00Z level=INFO msg=\"特权服务已启动\"\n"
	n, err := tee.Write([]byte(line))
	if err != nil || n != len(line) {
		t.Fatalf("write: n=%d err=%v", n, err)
	}
	lines, seq := sink.Since(0)
	if seq != 1 || len(lines) != 1 || !strings.Contains(lines[0], "特权服务已启动") {
		t.Fatalf("ring buffer: seq=%d lines=%v", seq, lines)
	}
	data, err := os.ReadFile(logFile)
	if err != nil || !strings.Contains(string(data), "特权服务已启动") {
		t.Fatalf("fallback file: err=%v data=%q", err, string(data))
	}
}
