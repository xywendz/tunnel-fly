package ipc

import (
	"reflect"
	"testing"
)

func TestLogSinkCursorAndRingOverflow(t *testing.T) {
	sink := NewLogSink(3)
	n, err := sink.Write([]byte("line1\nline2\nline3\n"))
	if err != nil || n != len("line1\nline2\nline3\n") {
		t.Fatalf("write: n=%d err=%v", n, err)
	}
	lines, seq := sink.Since(0)
	if seq != 3 || !reflect.DeepEqual(lines, []string{"line1", "line2", "line3"}) {
		t.Fatalf("initial: seq=%d lines=%v", seq, lines)
	}
	lines, seq = sink.Since(2)
	if seq != 3 || !reflect.DeepEqual(lines, []string{"line3"}) {
		t.Fatalf("incremental: seq=%d lines=%v", seq, lines)
	}
	_, _ = sink.Write([]byte("line4\nline5\n"))
	// Cursor 1 predates the retained window (seq=5, cap=3 -> first=2).
	lines, seq = sink.Since(1)
	if seq != 5 || !reflect.DeepEqual(lines, []string{"line3", "line4", "line5"}) {
		t.Fatalf("overflow: seq=%d lines=%v", seq, lines)
	}
	lines, seq = sink.Since(5)
	if seq != 5 || len(lines) != 0 {
		t.Fatalf("no duplicates expected: seq=%d lines=%v", seq, lines)
	}
}
