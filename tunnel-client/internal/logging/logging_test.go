package logging

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseLevel(t *testing.T) {
	cases := map[string]slog.Level{
		"":        slog.LevelInfo,
		"info":    slog.LevelInfo,
		"DEBUG":   slog.LevelDebug,
		"warning": slog.LevelWarn,
		"error":   slog.LevelError,
	}
	for in, want := range cases {
		got, err := ParseLevel(in)
		if err != nil || got != want {
			t.Fatalf("ParseLevel(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := ParseLevel("trace"); err == nil {
		t.Fatal("expected error for unknown level")
	}
}

func TestSetupWritesLogFileAndCreatesDir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "agent.log")
	closer, err := Setup("debug", path)
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	defer closer.Close()
	slog.Debug("hello-file-log", "answer", 42)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	if !strings.Contains(string(raw), "hello-file-log") || !strings.Contains(string(raw), "answer=42") {
		t.Fatalf("log file missing entry: %q", raw)
	}
}

func TestSetupFallsBackToStderrOnUnwritableFile(t *testing.T) {
	// A regular file used as a parent directory makes openLogFile fail.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	closer, err := Setup("info", filepath.Join(blocker, "agent.log"))
	if err == nil {
		t.Fatal("expected error for unwritable log file")
	}
	if closer != nil {
		closer.Close()
		t.Fatal("expected nil closer on fallback")
	}
	// The default logger must still be usable (stderr fallback).
	slog.Info("fallback-ok")
}
