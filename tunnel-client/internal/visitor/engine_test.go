package visitor

import (
	"errors"
	"testing"
)

func TestAllowNewStreamRateAndQuota(t *testing.T) {
	e := &Engine{cfg: &Config{MaxStreams: 2, NewStreamsPerSec: 2}}
	if err := e.allowNewStream(); err != nil {
		t.Fatalf("first stream should be admitted: %v", err)
	}
	if err := e.allowNewStream(); err != nil {
		t.Fatalf("second stream should be admitted: %v", err)
	}
	err := e.allowNewStream()
	if !errors.Is(err, errVisitorStreamRate) {
		t.Fatalf("expected rate limit error, got %v", err)
	}

	// Concurrency cap is reported separately from the rate limit.
	e2 := &Engine{cfg: &Config{MaxStreams: 2, NewStreamsPerSec: 100}}
	e2.active.Store(2)
	err = e2.allowNewStream()
	if !errors.Is(err, errVisitorStreamQuota) {
		t.Fatalf("expected quota error, got %v", err)
	}
}
