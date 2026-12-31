//go:build windows && (amd64 || arm64)

package visitor

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureWintunDLL(t *testing.T) {
	if err := ensureWintunDLL(); err != nil {
		t.Fatalf("ensureWintunDLL: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	target := filepath.Join(filepath.Dir(exe), "wintun.dll")
	b, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read deployed wintun.dll: %v", err)
	}
	if sha256.Sum256(b) != sha256.Sum256(embeddedWintunDLL) {
		t.Fatal("deployed wintun.dll does not match embedded official DLL")
	}
	if !canLoadWintunDLL() {
		t.Fatal("deployed wintun.dll cannot be loaded by LoadLibraryEx")
	}
}
