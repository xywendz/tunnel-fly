//go:build windows

package main

import (
	"strings"
	"testing"
)

func TestStopServiceCommandTargetsVisitorService(t *testing.T) {
	svc := &VisitorService{}
	cmd := svc.StopServiceCommand()
	if !strings.HasPrefix(cmd, "sc.exe stop ") || !strings.Contains(cmd, visitorServiceName) {
		t.Fatalf("unexpected stop command: %q", cmd)
	}
	if install := svc.InstallCommand(); !strings.Contains(install, visitorServiceName) {
		t.Fatalf("install command missing service name: %q", install)
	}
}
