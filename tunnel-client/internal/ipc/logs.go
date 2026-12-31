package ipc

import (
	"bytes"
	"sync"
)

// LogSink is a bounded, sequence-numbered ring buffer of log lines written by
// the privileged visitor service. The GUI polls new lines over IPC and shows
// them in the "实时日志" tab alongside Agent/System events.
type LogSink struct {
	mu    sync.Mutex
	lines []string
	seq   uint64
	cap   int
}

func NewLogSink(capacity int) *LogSink {
	if capacity <= 0 {
		capacity = 400
	}
	return &LogSink{cap: capacity}
}

func (l *LogSink) Write(p []byte) (int, error) {
	trimmed := bytes.TrimRight(p, "\r\n")
	for _, raw := range bytes.Split(trimmed, []byte("\n")) {
		line := string(bytes.TrimSpace(raw))
		if line == "" {
			continue
		}
		l.mu.Lock()
		l.seq++
		l.lines = append(l.lines, line)
		if len(l.lines) > l.cap {
			l.lines = append([]string(nil), l.lines[len(l.lines)-l.cap:]...)
		}
		l.mu.Unlock()
	}
	return len(p), nil
}

// Since returns every line with sequence greater than cursor and the latest
// sequence number. When cursor falls behind the retained window, all retained
// lines are returned so the GUI never misses recent connect/disconnect events.
// A cursor greater than seq means the privileged service restarted and its
// sequence was reset, so the full buffer is returned once instead of dropping
// every new line until seq catches up with the stale cursor.
func (l *LogSink) Since(cursor uint64) ([]string, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if cursor > l.seq {
		cursor = 0
	}
	first := l.seq - uint64(len(l.lines))
	start := cursor
	if start < first {
		start = first
	}
	if start > l.seq {
		start = l.seq
	}
	out := make([]string, 0, l.seq-start)
	for i := start; i < l.seq; i++ {
		out = append(out, l.lines[i-first])
	}
	return out, l.seq
}

func (l *LogSink) Seq() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq
}
