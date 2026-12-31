package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// FileTransferService exposes the desktop client's file-push workflow to the
// React UI: native file selection, starting an async transfer, polling status
// and cancelling. The actual file bytes are sent by the privileged visitor
// service over the existing WSS/yamux tunnel.
type FileTransferService struct {
	app     *application.App
	sys     *SystemService
	visitor *VisitorService
}

func (s *FileTransferService) setApp(app *application.App)  { s.app = app }
func (s *FileTransferService) setVisitor(v *VisitorService) { s.visitor = v }

// SelectFile opens the native open-file dialog and returns the chosen regular
// file. A cancelled dialog returns an empty SelectedFile without an error.
func (s *FileTransferService) SelectFile() (SelectedFile, error) {
	if s.app == nil {
		return SelectedFile{}, errors.New("文件对话框不可用")
	}
	p, err := s.app.Dialog.OpenFile().
		SetTitle("选择要传输到被控端的文件").
		CanChooseFiles(true).
		CanChooseDirectories(false).
		PromptForSingleSelection()
	if err != nil || strings.TrimSpace(p) == "" {
		return SelectedFile{}, nil
	}
	st, err := os.Stat(p)
	if err != nil {
		return SelectedFile{}, fmt.Errorf("读取文件信息失败: %w", err)
	}
	if !st.Mode().IsRegular() {
		return SelectedFile{}, errors.New("只能选择普通文件")
	}
	return SelectedFile{Path: p, Name: filepath.Base(p), Size: st.Size()}, nil
}

// Start begins sending the selected file to the currently connected target.
func (s *FileTransferService) Start(path string) ServiceResult {
	if s.sys != nil && !s.sys.snapshot().loggedIn {
		return ServiceResult{OK: false, Message: "请先登录用户账号"}
	}
	if s.visitor == nil {
		return ServiceResult{OK: false, Message: "访问端服务不可用"}
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return ServiceResult{OK: false, Message: "请先选择要传输的文件"}
	}
	return s.visitor.SendFile(path)
}

// Status returns the latest snapshot of the given transfer task (or the latest
// task when id is empty).
func (s *FileTransferService) Status(id string) ServiceResult {
	if s.visitor == nil {
		return ServiceResult{OK: false, Message: "访问端服务不可用"}
	}
	return s.visitor.GetFileTransfer(id)
}

// Cancel requests cancellation of the running transfer task.
func (s *FileTransferService) Cancel(id string) ServiceResult {
	if s.visitor == nil {
		return ServiceResult{OK: false, Message: "访问端服务不可用"}
	}
	return s.visitor.CancelFileTransfer(id)
}
