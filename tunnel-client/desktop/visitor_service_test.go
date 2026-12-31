//go:build windows

package main

import (
	"strings"
	"testing"

	"tunnel-client/desktop/internal/selfupdate"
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

func TestServiceBuildMatches(t *testing.T) {
	if !serviceBuildMatches(&ipc.Status{AuthVersion: ipc.AuthProtocolVersion, Version: selfupdate.Version}) {
		t.Fatal("same build version should match")
	}
	if serviceBuildMatches(&ipc.Status{AuthVersion: ipc.AuthProtocolVersion, Version: "old-build"}) {
		t.Fatal("stale service build must be flagged so it gets upgraded")
	}
	if serviceBuildMatches(&ipc.Status{AuthVersion: ipc.AuthProtocolVersion}) {
		t.Fatal("service without a build version must be flagged")
	}
	if serviceBuildMatches(nil) {
		t.Fatal("nil status must not match")
	}
}

func TestNextLogCursor(t *testing.T) {
	cases := []struct {
		name        string
		old, seq    uint64
		gotResponse bool
		want        uint64
	}{
		{"no response keeps cursor", 42, 0, false, 42},
		{"normal advance", 10, 15, true, 15},
		{"service restart resets cursor", 42, 3, true, 0},
		{"empty service restart", 42, 0, true, 0},
	}
	for _, tc := range cases {
		if got := nextLogCursor(tc.old, tc.seq, tc.gotResponse); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}
