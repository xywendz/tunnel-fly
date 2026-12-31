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
	// Transport is "p2p" when the file went over the direct connection, or
	// "relay" when it went through the server yamux tunnel (including fallback).
	Transport string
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
// It first tries a direct P2P connection; if establishing P2P fails before any
// file bytes are sent, it transparently falls back to the server relay.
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
	started := time.Now()
	transferID := fmt.Sprintf("%016x", protocol.NewRequestID())

	var p2pSessionID string
	var fallbackReason string
	if e.p2pEligible(time.Now()) {
		stream, sid, err := e.openP2PFileTransferStream(ctx)
		p2pSessionID = sid
		if err == nil {
			stopCancel := context.AfterFunc(ctx, func() { _ = stream.Close() })
			res, bytesRead, sendErr := e.sendFileOnStream(ctx, stream, transferID, src, fileName, size, onProgress, started)
			stopCancel()
			_ = stream.Close()
			if sendErr == nil {
				e.markP2PSuccess()
				res.Transport = "p2p"
				e.reportP2PResult(p2pSessionID, "p2p", 0, res.BytesSent, res.Duration, "")
				return res, nil
			}
			if ctx.Err() != nil {
				e.reportP2PResult(p2pSessionID, "p2p", protocol.ErrFileCancelled, bytesRead, time.Since(started), "cancelled")
				return nil, ctx.Err()
			}
			var fte *FileTransferError
			if errors.As(sendErr, &fte) {
				// Business rejection from the agent: relay would reject identically.
				e.reportP2PResult(p2pSessionID, "p2p", fte.Code, bytesRead, time.Since(started), fte.Message)
				return nil, sendErr
			}
			e.markP2PFailure(time.Now())
			if bytesRead > 0 {
				// File bytes already left the source: do not auto-retry.
				e.reportP2PResult(p2pSessionID, "p2p", protocol.ErrFileIO, bytesRead, time.Since(started), sendErr.Error())
				return nil, sendErr
			}
			e.logger.Warn("P2P 直连传输中断（尚未发送文件数据），降级为服务器中转",
				"p2p_session_id", p2pSessionID, "err", sendErr)
			fallbackReason = "p2p failed before data: " + sendErr.Error()
		} else {
			if ctx.Err() != nil {
				e.reportP2PResult(p2pSessionID, "p2p", protocol.ErrFileCancelled, 0, time.Since(started), "cancelled")
				return nil, ctx.Err()
			}
			var fte *FileTransferError
			if errors.As(err, &fte) {
				e.reportP2PResult(p2pSessionID, "p2p", fte.Code, 0, time.Since(started), fte.Message)
				return nil, err
			}
			e.markP2PFailure(time.Now())
			e.logger.Warn("P2P 直连建立失败，降级为服务器中转",
				"p2p_session_id", p2pSessionID, "err", err)
			fallbackReason = "p2p establish failed: " + err.Error()
		}
	}

	stream, err := e.openFileTransferStream(ctx)
	if err != nil {
		e.reportP2PResult(p2pSessionID, "relay", errorCodeForReport(err), 0, time.Since(started), err.Error())
		return nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = stream.Close() })
	res, _, sendErr := e.sendFileOnStream(ctx, stream, transferID, src, fileName, size, onProgress, started)
	stopCancel()
	_ = stream.Close()
	if sendErr != nil {
		e.reportP2PResult(p2pSessionID, "relay", errorCodeForReport(sendErr), 0, time.Since(started), sendErr.Error())
		return nil, sendErr
	}
	res.Transport = "relay"
	e.reportP2PResult(p2pSessionID, "relay", 0, res.BytesSent, res.Duration, fallbackReason)
	return res, nil
}

func errorCodeForReport(err error) uint32 {
	var fe *FileTransferError
	if errors.As(err, &fe) {
		return fe.Code
	}
	if errors.Is(err, context.Canceled) {
		return protocol.ErrFileCancelled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return protocol.ErrFileCancelled
	}
	return protocol.ErrInternal
}

// sendFileOnStream performs the FILE_OFFER / data / FILE_COMPLETE / FILE_RESULT
// exchange on an established file-transfer stream. It returns the number of
// bytes consumed from src so callers can decide whether a fallback retry is safe.
func (e *Engine) sendFileOnStream(ctx context.Context, stream net.Conn, transferID string, src io.Reader, fileName string, size int64, onProgress func(FileTransferProgress), started time.Time) (*FileTransferResult, int64, error) {
	if err := writeFileControl(stream, protocol.Message{
		Type: "FILE_OFFER", TransferID: transferID, FileName: fileName, FileSize: size,
	}); err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, fmt.Errorf("发送文件传输请求失败: %w", err)
	}
	_ = stream.SetReadDeadline(time.Now().Add(fileTransferIdleTimeout))
	resp, err := protocol.ReadMessage(stream)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, fmt.Errorf("读取被控端响应失败: %w", err)
	}
	switch resp.Type {
	case "FILE_ACCEPT":
		if resp.TransferID != "" && resp.TransferID != transferID {
			return nil, 0, errors.New("被控端响应与当前传输不匹配")
		}
	case "FILE_REJECT", "ERROR":
		return nil, 0, &FileTransferError{Code: resp.Code, Message: resp.Message}
	default:
		return nil, 0, fmt.Errorf("被控端返回了意外的响应: %s", resp.Type)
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
	counter := &countingReader{r: src}
	writer := &fileSenderWriter{
		ctx: ctx, conn: stream, hasher: hasher, onBytes: func(n int64) { report(n, false) },
	}
	buf := make([]byte, fileSendChunkSize)
	written, err := io.CopyBuffer(writer, io.LimitReader(counter, size), buf)
	if err != nil {
		if ctx.Err() != nil {
			return nil, counter.n, ctx.Err()
		}
		return nil, counter.n, fmt.Errorf("发送文件数据失败: %w", err)
	}
	if written != size {
		return nil, counter.n, fmt.Errorf("源文件读取不完整：期望 %d 字节，实际 %d 字节", size, written)
	}
	report(size, true)
	if err := ctx.Err(); err != nil {
		return nil, counter.n, err
	}
	sum := hex.EncodeToString(hasher.Sum(nil))
	if err := writeFileControl(stream, protocol.Message{
		Type: "FILE_COMPLETE", TransferID: transferID, SHA256: sum,
	}); err != nil {
		if ctx.Err() != nil {
			return nil, counter.n, ctx.Err()
		}
		return nil, counter.n, fmt.Errorf("发送文件完成帧失败: %w", err)
	}
	_ = stream.SetReadDeadline(time.Now().Add(fileTransferIdleTimeout))
	result, err := protocol.ReadMessage(stream)
	if err != nil {
		if ctx.Err() != nil {
			return nil, counter.n, ctx.Err()
		}
		return nil, counter.n, fmt.Errorf("等待被控端确认失败: %w", err)
	}
	if result.Type != "FILE_RESULT" || (result.TransferID != "" && result.TransferID != transferID) {
		return nil, counter.n, fmt.Errorf("被控端返回了意外的结果帧: %s", result.Type)
	}
	if result.Code != 0 {
		return nil, counter.n, &FileTransferError{Code: result.Code, Message: result.Message}
	}
	if result.SavedPath == "" || result.FileSize != size || !strings.EqualFold(result.SHA256, sum) {
		return nil, counter.n, errors.New("被控端返回的文件校验信息不一致")
	}
	return &FileTransferResult{
		FileName:  fileName,
		FileSize:  size,
		BytesSent: written,
		SHA256:    sum,
		SavedPath: result.SavedPath,
		Duration:  time.Since(started),
	}, counter.n, nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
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
	e.mu.Lock()
	sess := e.sess
	e.mu.Unlock()
	if sess == nil || sess.IsClosed() {
		return fail(errors.New("访问端隧道未连接（fail-closed）"))
	}
	if err := e.allowNewStream(); err != nil {
		return fail(fmt.Errorf("访问端流配额或新建速率超限: %w", err))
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
