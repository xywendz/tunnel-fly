//go:build windows

package main

import "golang.org/x/sys/windows"

// InstallService launches an elevated command prompt (UAC) to register and
// start the LocalSystem visitor service. It returns as soon as the elevated
// process is spawned; the GUI polls the pipe for readiness.
func (s *VisitorService) InstallService() error {
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString("cmd.exe")
	if err != nil {
		return err
	}
	args, err := windows.UTF16PtrFromString("/c " + s.InstallCommand())
	if err != nil {
		return err
	}
	dir, err := windows.UTF16PtrFromString("")
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, file, args, dir, windows.SW_HIDE)
}
