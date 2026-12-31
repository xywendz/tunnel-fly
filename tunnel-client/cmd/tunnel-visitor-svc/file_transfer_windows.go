//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"tunnel-client/internal/ipc"
	"tunnel-client/internal/protocol"
	"tunnel-client/internal/visitor"
)

type fileTransferTask struct {
	Status ipc.FileTransferStatus
	cancel context.CancelFunc
}

func (c *controller) snapshotTransferLocked() *ipc.FileTransferStatus {
	if c.transfer == nil {
		return nil
	}
	st := c.transfer.Status
	return &st
}

func (c *controller) cancelActiveTransferLocked() {
	if c.transfer != nil && c.transfer.Status.State == "running" && c.transfer.cancel != nil {
		c.transfer.cancel()
		c.transfer.cancel = nil
	}
}

// startFileTransfer opens the selected file under the pipe caller's token,
// then hands the open handle to a background sender. The IPC request returns
// immediately; the GUI polls file_status for progress.
func (c *controller) startFileTransfer(req ipc.Request, openFile ipc.FileOpener) ipc.Response {
	if req.Path == "" {
		return c.response(req, ipc.Response{OK: false, Message: "请先选择要传输的文件"})
	}
	c.mu.Lock()
	engine := c.engine
	if engine == nil || !engine.Connected() {
		c.mu.Unlock()
		return c.response(req, ipc.Response{OK: false, Message: "访问端尚未连接被控端，请先在访问端页面连接目标"})
	}
	if c.transfer != nil && c.transfer.Status.State == "running" {
		c.mu.Unlock()
		return c.response(req, ipc.Response{OK: false, Message: "已有文件传输进行中，请等待完成或先取消"})
	}
	c.mu.Unlock()

	if openFile == nil {
		return c.response(req, ipc.Response{OK: false, Message: "当前环境无法读取本地文件"})
	}
	f, err := openFile(req.Path)
	if err != nil {
		return c.response(req, ipc.Response{OK: false, Message: "无法读取所选文件（仅支持当前用户可读的普通文件）: " + err.Error()})
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return c.response(req, ipc.Response{OK: false, Message: "读取文件信息失败: " + err.Error()})
	}
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return c.response(req, ipc.Response{OK: false, Message: "只能传输普通文件"})
	}
	name := filepath.Base(req.Path)

	c.mu.Lock()
	if c.engine != engine || engine == nil || !engine.Connected() {
		c.mu.Unlock()
		_ = f.Close()
		return c.response(req, ipc.Response{OK: false, Message: "访问端尚未连接被控端，请先在访问端页面连接目标"})
	}
	if c.transfer != nil && c.transfer.Status.State == "running" {
		c.mu.Unlock()
		_ = f.Close()
		return c.response(req, ipc.Response{OK: false, Message: "已有文件传输进行中，请等待完成或先取消"})
	}
	c.transferSeq++
	id := fmt.Sprintf("ft-%d-%d", time.Now().UnixMilli(), c.transferSeq)
	ctx, cancel := context.WithCancel(context.Background())
	task := &fileTransferTask{
		Status: ipc.FileTransferStatus{
			ID: id, FileName: name, FileSize: st.Size(), State: "running",
			StartedAtMs: time.Now().UnixMilli(),
		},
		cancel: cancel,
	}
	c.transfer = task
	snap := c.snapshotTransferLocked()
	c.mu.Unlock()

	slog.Info("开始向被控端传输文件", "transfer_id", id, "file", name, "size", st.Size())
	go c.runFileTransfer(ctx, engine, f, task)
	return c.response(req, ipc.Response{OK: true, Message: "文件传输已开始", Transfer: snap})
}

func (c *controller) runFileTransfer(ctx context.Context, engine *visitor.Engine, f *os.File, task *fileTransferTask) {
	defer f.Close()
	name, size := task.Status.FileName, task.Status.FileSize
	res, err := engine.SendFile(ctx, f, name, size, func(p visitor.FileTransferProgress) {
		c.mu.Lock()
		if c.transfer == task && task.Status.State == "running" {
			task.Status.BytesSent = p.BytesSent
		}
		c.mu.Unlock()
	})
	finished := time.Now().UnixMilli()
	c.mu.Lock()
	if c.transfer == task {
		task.cancel = nil
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				task.Status.State = "cancelled"
				task.Status.Message = "已取消传输"
			} else {
				task.Status.State = "failed"
				task.Status.Message = describeFileTransferError(err)
			}
		} else {
			task.Status.State = "completed"
			task.Status.BytesSent = res.BytesSent
			task.Status.FileSize = res.FileSize
			task.Status.SavedPath = res.SavedPath
			task.Status.SHA256 = res.SHA256
			task.Status.Transport = res.Transport
			task.Status.Message = "传输完成"
		}
		task.Status.FinishedAtMs = finished
	}
	c.mu.Unlock()
	if err != nil {
		slog.Warn("向被控端传输文件失败", "transfer_id", task.Status.ID, "file", name, "err", err)
		return
	}
	slog.Info("文件传输完成", "transfer_id", task.Status.ID, "file", name, "saved_path", res.SavedPath,
		"size", res.FileSize, "duration", res.Duration.Round(time.Millisecond))
}

func (c *controller) fileTransferStatus(req ipc.Request) ipc.Response {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.transfer == nil {
		return c.response(req, ipc.Response{OK: true, Message: "暂无文件传输任务"})
	}
	if req.TransferID != "" && c.transfer.Status.ID != req.TransferID {
		return c.response(req, ipc.Response{OK: false, Message: "未找到该文件传输任务"})
	}
	return c.response(req, ipc.Response{OK: true, Transfer: c.snapshotTransferLocked()})
}

func (c *controller) cancelFileTransfer(req ipc.Request) ipc.Response {
	c.mu.Lock()
	task := c.transfer
	if task == nil || (req.TransferID != "" && task.Status.ID != req.TransferID) {
		c.mu.Unlock()
		return c.response(req, ipc.Response{OK: false, Message: "未找到该文件传输任务"})
	}
	if task.Status.State == "running" && task.cancel != nil {
		task.cancel()
		task.cancel = nil
	}
	snap := c.snapshotTransferLocked()
	state := task.Status.State
	c.mu.Unlock()
	msg := "正在取消文件传输"
	if state != "running" {
		msg = "任务已结束"
	}
	return c.response(req, ipc.Response{OK: true, Message: msg, Transfer: snap})
}

func describeFileTransferError(err error) string {
	var fe *visitor.FileTransferError
	if errors.As(err, &fe) {
		switch fe.Code {
		case protocol.ErrFileDisabled:
			return "被控端已禁用文件接收"
		case protocol.ErrFileNameInvalid:
			return "被控端拒绝文件名：" + fe.Message
		case protocol.ErrFileTooLarge:
			return "文件超过被控端大小上限"
		case protocol.ErrFileChecksum:
			return "文件完整性校验失败，已放弃保存"
		case protocol.ErrFileIO:
			return "被控端文件读写失败：" + fe.Message
		case protocol.ErrFileCancelled:
			return "已取消传输"
		}
	}
	if errors.Is(err, context.Canceled) {
		return "已取消传输"
	}
	return err.Error()
}
