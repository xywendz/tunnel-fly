package visitor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tunnel-client/internal/protocol"
)

const (
	fileTransferIdleTimeout = 2 * time.Minute
	fileSendChunkSize       = 256 * 1024
	fileProgressInterval    = 100 * time.Millisecond
)

// FileTransferProgress is reported while a file is being sent.
type FileTransferProgress struct {
	FileName  string
	FileSize  int64
	BytesSent int64
}

// FileTransferResult describes a file accepted and committed by the agent.
type FileTransferResult struct {
	FileName  string
	FileSize  int64
	BytesSent int64
	SHA256    string
	SavedPath string
	Duration  time.Duration
}

// FileTransferError is returned when the agent rejects a file or reports a
// receive-side failure. Code is one of the protocol.ErrFile* values.
type FileTransferError struct {
	Code    uint32
	Message string
}

func (e *FileTransferError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = protocol.ErrorMessage(e.Code)
	}
	return fmt.Sprintf("被控端拒绝或未能接收文件: %s (%d)", msg, e.Code)
}

// SendFilePath opens a local file and sends it to the paired controlled end.
func (e *Engine) SendFilePath(ctx context.Context, filePath string, onProgress func(FileTransferProgress)) (*FileTransferResult, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("打开待传输文件失败: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("读取待传输文件信息失败: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("只能传输普通文件")
	}
	return e.SendFile(ctx, f, filepath.Base(filePath), st.Size(), onProgress)
}

// SendFile streams exactly size bytes from src to the paired controlled end.
// The agent saves the file under a non-conflicting name in its receive
// directory and returns the committed path and SHA-256.
func (e *Engine) SendFile(ctx context.Context, src io.Reader, fileName string, size int64, onProgress func(FileTransferProgress)) (*FileTransferResult, error) {
	if src == nil {
		return nil, errors.New("待传输文件为空")
	}
	if strings.TrimSpace(fileName) == "" {
		return nil, errors.New("文件名不能为空")
	}
	if size < 0 {
		return nil, errors.New("文件大小无效")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stream, err := e.openFileTransferStream(ctx)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	// Cancelling the context closes the stream, which unblocks any in-flight
	// read/write and lets the agent discard its partial temp file.
	stopCancel := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stopCancel()

	transferID := fmt.Sprintf("%016x", protocol.NewRequestID())
	started := time.Now()
	if err := writeFileControl(stream, protocol.Message{
		Type: "FILE_OFFER", TransferID: transferID, FileName: fileName, FileSize: size,
	}); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("发送文件传输请求失败: %w", err)
	}
	_ = stream.SetReadDeadline(time.Now().Add(fileTransferIdleTimeout))
	resp, err := protocol.ReadMessage(stream)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("读取被控端响应失败: %w", err)
	}
	switch resp.Type {
	case "FILE_ACCEPT":
		if resp.TransferID != "" && resp.TransferID != transferID {
			return nil, errors.New("被控端响应与当前传输不匹配")
		}
	case "FILE_REJECT", "ERROR":
		return nil, &FileTransferError{Code: resp.Code, Message: resp.Message}
	default:
		return nil, fmt.Errorf("被控端返回了意外的响应: %s", resp.Type)
	}

	hasher := sha256.New()
	var reported int64 = -1
	lastReport := time.Time{}
	report := func(n int64, force bool) {
		if onProgress == nil {
			return
		}
		if n == reported && !force {
			return
		}
		if !force && n != size && time.Since(lastReport) < fileProgressInterval {
			return
		}
		reported = n
		lastReport = time.Now()
		onProgress(FileTransferProgress{FileName: fileName, FileSize: size, BytesSent: n})
	}
	report(0, true)
	writer := &fileSenderWriter{
		ctx: ctx, conn: stream, hasher: hasher, onBytes: func(n int64) { report(n, false) },
	}
	buf := make([]byte, fileSendChunkSize)
	written, err := io.CopyBuffer(writer, io.LimitReader(src, size), buf)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("发送文件数据失败: %w", err)
	}
	if written != size {
		return nil, fmt.Errorf("源文件读取不完整：期望 %d 字节，实际 %d 字节", size, written)
	}
	report(size, true)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sum := hex.EncodeToString(hasher.Sum(nil))
	if err := writeFileControl(stream, protocol.Message{
		Type: "FILE_COMPLETE", TransferID: transferID, SHA256: sum,
	}); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("发送文件完成帧失败: %w", err)
	}
	_ = stream.SetReadDeadline(time.Now().Add(fileTransferIdleTimeout))
	result, err := protocol.ReadMessage(stream)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("等待被控端确认失败: %w", err)
	}
	if result.Type != "FILE_RESULT" || (result.TransferID != "" && result.TransferID != transferID) {
		return nil, fmt.Errorf("被控端返回了意外的结果帧: %s", result.Type)
	}
	if result.Code != 0 {
		return nil, &FileTransferError{Code: result.Code, Message: result.Message}
	}
	if result.SavedPath == "" || result.FileSize != size || !strings.EqualFold(result.SHA256, sum) {
		return nil, errors.New("被控端返回的文件校验信息不一致")
	}
	return &FileTransferResult{
		FileName:  fileName,
		FileSize:  size,
		BytesSent: written,
		SHA256:    sum,
		SavedPath: result.SavedPath,
		Duration:  time.Since(started),
	}, nil
}

func writeFileControl(conn net.Conn, msg protocol.Message) error {
	_ = conn.SetWriteDeadline(time.Now().Add(fileTransferIdleTimeout))
	return protocol.WriteMessage(conn, msg)
}

type fileSenderWriter struct {
	ctx     context.Context
	conn    net.Conn
	hasher  io.Writer
	sent    int64
	onBytes func(int64)
}

func (w *fileSenderWriter) Write(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(fileTransferIdleTimeout))
	n, err := w.conn.Write(p)
	if n > 0 {
		_, _ = w.hasher.Write(p[:n])
		w.sent += int64(n)
		if w.onBytes != nil {
			w.onBytes(w.sent)
		}
	}
	return n, err
}

// openFileTransferStream opens a dedicated yamux stream to the paired agent.
// Unlike dialTunnel it does not require the destination to match a route: the
// server authorizes the stream at the paired-session level and relays it.
func (e *Engine) openFileTransferStream(ctx context.Context) (net.Conn, error) {
	fail := func(err error) (net.Conn, error) {
		e.logger.Warn("访问端文件传输流建立失败", "err", err)
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if !e.allowNewStream() {
		return fail(errors.New("访问端流配额或新建速率超限"))
	}
	e.mu.Lock()
	sess := e.sess
	e.mu.Unlock()
	if sess == nil || sess.IsClosed() {
		return fail(errors.New("访问端隧道未连接（fail-closed）"))
	}
	stream, err := sess.OpenStream()
	if err != nil {
		e.triggerReconnect("打开文件传输流失败: " + err.Error())
		return fail(fmt.Errorf("打开文件传输流失败: %w", err))
	}
	// Abort the handshake promptly if the user cancels before the stream is
	// established; SendFile installs its own AfterFunc for the data phase.
	stopHandshake := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stopHandshake()
	h := protocol.StreamHeader{
		RequestID: protocol.NewRequestID(),
		Protocol:  protocol.ProtoFileTransfer,
		Flags:     protocol.FlagFileTransfer,
		ClientID:  e.clientID.Load(),
	}
	h.SetSource(netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
	_ = stream.SetDeadline(time.Now().Add(25 * time.Second))
	if err := h.WriteHeader(stream); err != nil {
		_ = stream.Close()
		if ctx.Err() != nil {
			return fail(ctx.Err())
		}
		e.triggerReconnect("发送文件传输流头部失败: " + err.Error())
		return fail(fmt.Errorf("发送文件传输流头部失败: %w", err))
	}
	code, err := protocol.ReadAck(stream)
	if err != nil {
		_ = stream.Close()
		if ctx.Err() != nil {
			return fail(ctx.Err())
		}
		e.triggerReconnect("文件传输流握手超时或中断: " + err.Error())
		return fail(fmt.Errorf("文件传输流握手超时或中断: %w", err))
	}
	_ = stream.SetDeadline(time.Time{})
	if code != 0 {
		_ = stream.Close()
		if code == protocol.ErrClientOffline || code == protocol.ErrInternal {
			e.triggerReconnect(fmt.Sprintf("被控端不可用 (%d)", code))
		}
		if code >= protocol.ErrFileDisabled && code <= protocol.ErrFileCancelled {
			return fail(&FileTransferError{Code: code})
		}
		if code == protocol.ErrProtoMismatch {
			return fail(errors.New("服务端或被控端版本不支持文件传输（协议不匹配）"))
		}
		return fail(fmt.Errorf("文件传输流被拒绝: %s (%d)", protocol.ErrorMessage(code), code))
	}
	e.logger.Debug("访问端文件传输流已建立", "request_id", h.RequestID)
	e.active.Add(1)
	return &countedConn{Conn: stream, onClose: func(d int64) { e.active.Add(d) }}, nil
}
