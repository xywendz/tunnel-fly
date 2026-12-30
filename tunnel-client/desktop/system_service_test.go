//go:build windows

package main

import (
	"testing"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// Regression test: Load/Save/Logout emit "system-status" while holding s.mu;
// emitting must never re-enter Status() and deadlock the GUI before app.Run().
func TestSystemServiceEmitDoesNotDeadlock(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	app := application.New(application.Options{Name: "TunnelFlyTest"})
	svc := &SystemService{app: app}

	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.Load()
		_ = svc.Save(defaultSystemConfig())
		svc.Logout()
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("SystemService deadlocked while emitting system-status")
	}
}
