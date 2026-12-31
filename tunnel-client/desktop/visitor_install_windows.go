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

// InstallService launches an elevated command prompt (UAC) to register and
// start the LocalSystem visitor service, then waits for the elevated install
// to finish and for the IPC pipe to become ready.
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
		return fmt.Errorf("启动管理员安装失败: %w", callErr)
	}
	if ei.Process == 0 {
		return nil
	}
	defer func() { _ = windows.CloseHandle(ei.Process) }()

	// Wait for UAC confirmation and sc.exe commands (bounded).
	wait, err := windows.WaitForSingleObject(ei.Process, 60*1000)
	if err != nil || wait != windows.WAIT_OBJECT_0 {
		return errors.New("管理员安装等待超时，请复制安装命令手动执行")
	}
	var exitCode uint32
	if err := windows.GetExitCodeProcess(ei.Process, &exitCode); err != nil {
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
