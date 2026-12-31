//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// instanceLock is an exclusive lock on a per-user lock file. The lock is held
// by the OS kernel and is released automatically when the process exits,
// crashes or is killed, so it can never become stale.
type instanceLock struct {
	file *os.File
	ol   *windows.Overlapped
}

// acquireInstanceLock tries to take the single-instance lock in the per-user
// config directory. The bool result is false when another TunnelFly process
// already holds it.
func acquireInstanceLock() (*instanceLock, bool, error) {
	dir, err := instanceLockDir()
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	path := filepath.Join(dir, "instance.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, err
	}
	// Lock a byte far past the (empty) file so tools that read the file do not
	// touch the locked range. LockFileEx is mandatory on Windows.
	ol := &windows.Overlapped{Offset: 1 << 20}
	err = windows.LockFileEx(windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, ol)
	if err != nil {
		_ = f.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) ||
			errors.Is(err, windows.ERROR_IO_PENDING) ||
			errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return &instanceLock{file: f, ol: ol}, true, nil
}

func instanceLockDir() (string, error) {
	base := os.Getenv("APPDATA")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, "AppData", "Roaming")
	}
	return filepath.Join(base, "TunnelFly"), nil
}

// Release unlocks and closes the lock file. Safe to call on a nil lock or
// multiple times.
func (l *instanceLock) Release() {
	if l == nil || l.file == nil {
		return
	}
	_ = windows.UnlockFileEx(windows.Handle(l.file.Fd()), 0, 1, 0, l.ol)
	_ = l.file.Close()
	l.file = nil
}

// showNativeMessage displays a native message box. The GUI is built with
// -H windowsgui and has no console, so duplicate launches must report through
// a native dialog.
func showNativeMessage(title, text string) {
	user32 := windows.NewLazySystemDLL("user32.dll")
	proc := user32.NewProc("MessageBoxW")
	titlePtr, _ := syscall.UTF16PtrFromString(title)
	textPtr, _ := syscall.UTF16PtrFromString(text)
	// MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND | MB_TOPMOST
	const flags = 0x00000000 | 0x00000040 | 0x00010000 | 0x00040000
	proc.Call(0,
		uintptr(unsafe.Pointer(textPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		flags)
}
