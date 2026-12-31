//go:build windows

package main

import (
	"strings"
	"testing"

	"tunnel-client/internal/ipc"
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

func TestServiceVersionCompatible(t *testing.T) {
	if ok, msg := serviceVersionCompatible(&ipc.Status{AuthVersion: ipc.AuthProtocolVersion, Version: "v1.0.0"}); !ok || msg != "" {
		t.Fatalf("current service rejected: ok=%v msg=%q", ok, msg)
	}
	// Services built before the host_id + token pairing model report no
	// auth_version and must be flagged as outdated.
	if ok, msg := serviceVersionCompatible(&ipc.Status{}); ok || !strings.Contains(msg, "版本过旧") {
		t.Fatalf("legacy service accepted: ok=%v msg=%q", ok, msg)
	}
	if ok, _ := serviceVersionCompatible(nil); ok {
		t.Fatal("nil status accepted")
	}
}
