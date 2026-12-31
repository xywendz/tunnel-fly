// Package logging configures process-wide slog output for the CLI daemons.
package logging

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// ParseLevel converts a config logging.level value into a slog.Level.
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("unknown logging.level %q (supported: debug, info, warn, error)", s)
	}
}

// Setup installs the default slog logger. Logs always go to stderr; when
// logFile is non-empty they are also appended to that file, creating parent
// directories and the file as needed. An invalid level falls back to info and
// an unwritable log file falls back to stderr only; either problem is returned
// as a non-nil error together with the usable logger so callers can warn and
// keep running. The returned closer is nil when no file was opened.
func Setup(level, logFile string) (io.Closer, error) {
	lvl, err := ParseLevel(level)
	opts := &slog.HandlerOptions{Level: lvl}
	var w io.Writer = os.Stderr
	var closer io.Closer
	if p := strings.TrimSpace(logFile); p != "" {
		f, fileErr := openLogFile(p)
		if fileErr != nil {
			if err != nil {
				err = fmt.Errorf("%v; %w", err, fileErr)
			} else {
				err = fileErr
			}
		} else {
			// Write the file first so a broken stderr (e.g. a daemon without a
			// console) can never stop log lines from reaching the log file.
			w = io.MultiWriter(f, os.Stderr)
			closer = f
		}
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(w, opts)))
	return closer, err
}

func openLogFile(path string) (*os.File, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create log directory %s: %w", dir, err)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open log file %s: %w", path, err)
	}
	return f, nil
}
