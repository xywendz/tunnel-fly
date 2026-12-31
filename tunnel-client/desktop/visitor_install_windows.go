//go:build windows

package main

import (
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"tunnel-client/internal/ipc"
)

const seeMaskNoCloseProcess = 0x00000040

// shellExecuteInfoW mirrors SHELLEXECUTEINFOW from shellapi.h.
type shellExecuteInfoW struct {
	Size       uint32
	Mask       uint32
	Hwnd       windows.Handle
	Verb       *uint16
	File       *uint16
	Parameters *uint16
	Directory  *uint16
	Show       int32
	HInstApp   windows.Handle
	IDList     unsafe.Pointer
	Class      *uint16
	HkeyClass  windows.Handle
	HotKey     uint32
	Icon       unsafe.Pointer
	Process    windows.Handle
}

var procShellExecuteExW = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

// runElevatedCommand runs a cmd.exe command line with UAC elevation and waits
// for it to finish, returning its exit code.
func runElevatedCommand(command string, timeout time.Duration) (uint32, error) {
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return 0, err
	}
	file, err := windows.UTF16PtrFromString("cmd.exe")
	if err != nil {
		return 0, err
	}
	args, err := windows.UTF16PtrFromString("/c " + command)
	if err != nil {
		return 0, err
	}
	dir, err := windows.UTF16PtrFromString("")
	if err != nil {
		return 0, err
	}
	ei := &shellExecuteInfoW{
		Size:       uint32(unsafe.Sizeof(shellExecuteInfoW{})),
		Mask:       seeMaskNoCloseProcess,
		Verb:       verb,
		File:       file,
		Parameters: args,
		Directory:  dir,
		Show:       windows.SW_HIDE,
	}
	r1, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(ei)))
	if r1 == 0 {
		return 0, fmt.Errorf("启动管理员命令失败: %w", callErr)
	}
	if ei.Process == 0 {
		return 0, nil
	}
	defer func() { _ = windows.CloseHandle(ei.Process) }()

	wait, err := windows.WaitForSingleObject(ei.Process, uint32(timeout/time.Millisecond))
	if err != nil || wait != windows.WAIT_OBJECT_0 {
		return 0, errors.New("管理员命令等待超时，请复制命令手动执行")
	}
	var exitCode uint32
	if err := windows.GetExitCodeProcess(ei.Process, &exitCode); err != nil {
		return 0, err
	}
	return exitCode, nil
}

// InstallService launches an elevated command prompt (UAC) to register and
// start the LocalSystem visitor service, then waits for the elevated install
// to finish and for the IPC pipe to become ready.
func (s *VisitorService) InstallService() error {
	exitCode, err := runElevatedCommand(s.InstallCommand(), 60*time.Second)
	if err != nil {
		return err
	}
	if exitCode != 0 {
		return fmt.Errorf("特权服务安装命令失败（退出码 %d），请复制安装命令手动执行", exitCode)
	}
	// The service may still be creating its named pipe right after start.
	for i := 0; i < 25; i++ {
		c, err := ipc.Dial()
		if err == nil {
			_ = c.Close()
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("安装命令已执行，但特权服务尚未就绪，请稍后重试")
}

// queryServiceState returns the current Windows service state (SERVICE_STOPPED,
// SERVICE_RUNNING, ...).
func queryServiceState(name string) (uint32, error) {
	mgr, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(mgr)
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	svc, err := windows.OpenService(mgr, p, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(svc)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(svc, &st); err != nil {
		return 0, err
	}
	return st.CurrentState, nil
}

// StopService stops the LocalSystem visitor service through an elevated
// sc.exe stop (UAC). It first asks the running proxy to stop over IPC so the
// WinTUN adapter and split routes are released gracefully, then waits until the
// service reports SERVICE_STOPPED and its named pipe is gone.
func (s *VisitorService) StopService() error {
	// Best-effort graceful stop of the proxy engine; the service's own
	// shutdown path also tears down the engine when it receives the stop.
	_ = s.call(ipc.Request{Action: "stop"})

	exitCode, err := runElevatedCommand(s.StopServiceCommand(), 30*time.Second)
	if err != nil {
		return err
	}
	// 1062 = ERROR_SERVICE_NOT_ACTIVE (already stopped);
	// 1060 = ERROR_SERVICE_DOES_NOT_EXIST (not installed).
	if exitCode != 0 && exitCode != 1062 && exitCode != 1060 {
		return fmt.Errorf("停止特权服务失败（退出码 %d），请以管理员身份执行 %s", exitCode, s.StopServiceCommand())
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		state, err := queryServiceState(visitorServiceName)
		if err != nil || state == windows.SERVICE_STOPPED {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("特权服务停止超时，请稍后重试或手动执行 " + s.StopServiceCommand())
		}
		time.Sleep(200 * time.Millisecond)
	}
	for i := 0; i < 20; i++ {
		c, err := ipc.Dial()
		if err != nil {
			return nil
		}
		_ = c.Close()
		time.Sleep(150 * time.Millisecond)
	}
	return nil
}
