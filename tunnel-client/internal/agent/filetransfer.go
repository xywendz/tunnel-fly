package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"tunnel-client/internal/protocol"
)

const (
	// DefaultMaxFileSize is the default per-file receive limit (4 GiB).
	DefaultMaxFileSize int64 = 4 << 30
	// fileTransferIdleTimeout bounds a silent file stream in either direction.
	fileTransferIdleTimeout = 2 * time.Minute
	maxReceiveNameRunes     = 180
)

// FileTransferConfig controls inbound visitor -> agent file pushes. A nil
// Enabled defaults to true so existing configs keep working unchanged.
type FileTransferConfig struct {
	Enabled     *bool  `yaml:"enabled,omitempty"`
	ReceiveDir  string `yaml:"receive_dir,omitempty"`
	MaxFileSize int64  `yaml:"max_file_size,omitempty"`
}

func (f *FileTransferConfig) normalize() error {
	if f.Enabled == nil {
		enabled := true
		f.Enabled = &enabled
	}
	if strings.TrimSpace(f.ReceiveDir) == "" {
		f.ReceiveDir = DefaultReceiveDir()
	}
	abs, err := filepath.Abs(f.ReceiveDir)
	if err != nil {
		return fmt.Errorf("file_transfer.receive_dir: %w", err)
	}
	f.ReceiveDir = abs
	if f.MaxFileSize <= 0 {
		f.MaxFileSize = DefaultMaxFileSize
	}
	return nil
}

// IsEnabled reports whether inbound file transfer is enabled.
func (f FileTransferConfig) IsEnabled() bool { return f.Enabled == nil || *f.Enabled }

// DefaultReceiveDir is the default receive directory. On Windows it is
// %USERPROFILE%\Downloads\TunnelFly; elsewhere it is ./received so a
// zero-config CLI run does not depend on a home directory.
func DefaultReceiveDir() string {
	if runtime.GOOS == "windows" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, "Downloads", "TunnelFly")
		}
	}
	return filepath.Join(".", "received")
}

// ReceiveDir returns the resolved directory where inbound files are saved.
func (a *Agent) ReceiveDir() string { return a.fileTransfer.ReceiveDir }

func (a *Agent) handleFileTransfer(conn net.Conn, h *protocol.StreamHeader) {
	_ = conn.SetDeadline(time.Now().Add(fileTransferIdleTimeout))
	offer, err := protocol.ReadMessage(conn)
	if err != nil {
		a.logger.Warn("被控端读取文件传输请求失败", "request_id", h.RequestID, "err", err)
		return
	}
	if offer.Type != "FILE_OFFER" {
		a.rejectFileOffer(conn, offer.TransferID, protocol.ErrProtoMismatch, "expected FILE_OFFER")
		return
	}
	if offer.TransferID == "" {
		a.rejectFileOffer(conn, offer.TransferID, protocol.ErrProtoMismatch, "missing transfer id")
		return
	}
	if offer.FileSize < 0 {
		a.rejectFileOffer(conn, offer.TransferID, protocol.ErrFileIO, "invalid file size")
		return
	}
	if offer.FileSize > a.fileTransfer.MaxFileSize {
		a.rejectFileOffer(conn, offer.TransferID, protocol.ErrFileTooLarge,
			fmt.Sprintf("file size %d exceeds limit %d", offer.FileSize, a.fileTransfer.MaxFileSize))
		return
	}
	safeName, err := sanitizeFileName(offer.FileName)
	if err != nil {
		a.rejectFileOffer(conn, offer.TransferID, protocol.ErrFileNameInvalid, err.Error())
		return
	}
	if err := os.MkdirAll(a.fileTransfer.ReceiveDir, 0o700); err != nil {
		a.rejectFileOffer(conn, offer.TransferID, protocol.ErrFileIO, "create receive directory: "+err.Error())
		return
	}
	tmp, err := os.CreateTemp(a.fileTransfer.ReceiveDir, ".tunnel-fly-*.part")
	if err != nil {
		a.rejectFileOffer(conn, offer.TransferID, protocol.ErrFileIO, "create temp file: "+err.Error())
		return
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		_ = tmp.Close()
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := protocol.WriteMessage(conn, protocol.Message{Type: "FILE_ACCEPT", TransferID: offer.TransferID}); err != nil {
		a.logger.Warn("被控端确认文件传输失败", "request_id", h.RequestID, "err", err)
		return
	}

	resultErr := func(code uint32, msg string) {
		_ = conn.SetWriteDeadline(time.Now().Add(fileTransferIdleTimeout))
		_ = protocol.WriteMessage(conn, protocol.Message{
			Type: "FILE_RESULT", TransferID: offer.TransferID, Code: code, Message: msg,
		})
		a.logger.Warn("被控端接收文件失败", "request_id", h.RequestID, "file", safeName, "code", code, "err", msg)
	}

	hasher := sha256.New()
	reader := &deadlineReader{conn: conn, timeout: fileTransferIdleTimeout}
	written, err := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(reader, offer.FileSize))
	if err != nil {
		// The peer may have cancelled or the tunnel dropped; the temp file is
		// removed by the deferred cleanup.
		a.logger.Warn("被控端接收文件数据中断", "request_id", h.RequestID, "file", safeName, "err", err)
		return
	}
	if written != offer.FileSize {
		resultErr(protocol.ErrFileIO, fmt.Sprintf("incomplete file data: got %d of %d bytes", written, offer.FileSize))
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(fileTransferIdleTimeout))
	done, err := protocol.ReadMessage(conn)
	if err != nil {
		a.logger.Warn("被控端读取文件完成帧失败", "request_id", h.RequestID, "file", safeName, "err", err)
		return
	}
	if done.Type != "FILE_COMPLETE" || done.TransferID != offer.TransferID {
		resultErr(protocol.ErrProtoMismatch, "invalid FILE_COMPLETE frame")
		return
	}
	sum := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(done.SHA256, sum) {
		resultErr(protocol.ErrFileChecksum, "file checksum mismatch")
		return
	}
	if err := tmp.Sync(); err != nil {
		resultErr(protocol.ErrFileIO, "sync temp file: "+err.Error())
		return
	}
	if err := tmp.Close(); err != nil {
		resultErr(protocol.ErrFileIO, "close temp file: "+err.Error())
		return
	}
	finalPath, err := commitReceivedFile(a.fileTransfer.ReceiveDir, safeName, tmpPath)
	if err != nil {
		resultErr(protocol.ErrFileIO, "commit received file: "+err.Error())
		return
	}
	committed = true
	_ = conn.SetWriteDeadline(time.Now().Add(fileTransferIdleTimeout))
	if err := protocol.WriteMessage(conn, protocol.Message{
		Type: "FILE_RESULT", TransferID: offer.TransferID, FileSize: offer.FileSize,
		SHA256: sum, SavedPath: finalPath,
	}); err != nil {
		a.logger.Warn("被控端回传文件结果失败", "request_id", h.RequestID, "file", safeName, "saved_path", finalPath, "err", err)
		return
	}
	a.logger.Info("被控端已接收文件", "request_id", h.RequestID, "file", safeName,
		"size", offer.FileSize, "saved_path", finalPath, "sha256", sum)
}

func (a *Agent) rejectFileOffer(conn net.Conn, transferID string, code uint32, msg string) {
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_ = protocol.WriteMessage(conn, protocol.Message{
		Type: "FILE_REJECT", TransferID: transferID, Code: code, Message: msg,
	})
	a.logger.Warn("被控端拒绝文件传输", "transfer_id", transferID, "code", code, "err", msg)
}

// deadlineReader refreshes the read deadline before every read so a large but
// steadily progressing transfer never times out, while a silent peer does.
type deadlineReader struct {
	conn    net.Conn
	timeout time.Duration
}

func (r *deadlineReader) Read(p []byte) (int, error) {
	if r.timeout > 0 {
		_ = r.conn.SetReadDeadline(time.Now().Add(r.timeout))
	}
	return r.conn.Read(p)
}

// sanitizeFileName reduces a peer-supplied name to a safe base filename that
// cannot escape the receive directory and is valid on both Windows and Unix.
func sanitizeFileName(name string) (string, error) {
	name = strings.ReplaceAll(name, "\\", "/")
	name = path.Base(name)
	if name == "" || name == "." || name == "/" || name == ".." {
		return "", errors.New("empty or invalid file name")
	}
	var b strings.Builder
	for _, r := range name {
		if r == 0 || r < 0x20 || r == 0x7f {
			continue
		}
		switch r {
		case '<', '>', ':', '"', '|', '?', '*':
			r = '_'
		}
		b.WriteRune(r)
	}
	out := strings.TrimRight(strings.TrimSpace(b.String()), ". ")
	if out == "" || out == "." || out == ".." {
		return "", errors.New("empty or invalid file name")
	}
	if isReservedWindowsName(out) {
		out = "_" + out
	}
	return truncateFileName(out, maxReceiveNameRunes), nil
}

func isReservedWindowsName(name string) bool {
	base := name
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	upper := strings.ToUpper(strings.TrimRight(base, " "))
	switch upper {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	if len(upper) == 4 && (strings.HasPrefix(upper, "COM") || strings.HasPrefix(upper, "LPT")) {
		return upper[3] >= '1' && upper[3] <= '9'
	}
	return false
}

func truncateFileName(name string, maxRunes int) string {
	runes := []rune(name)
	if len(runes) <= maxRunes {
		return name
	}
	ext := filepath.Ext(name)
	extRunes := []rune(ext)
	if len(extRunes) > maxRunes/3 {
		ext, extRunes = "", nil
	}
	base := []rune(strings.TrimSuffix(name, ext))
	limit := maxRunes - len(extRunes)
	if limit < 1 {
		limit = 1
	}
	if len(base) > limit {
		base = base[:limit]
	}
	out := strings.TrimRight(string(base), ". ") + ext
	if out == "" {
		return "file"
	}
	return out
}

func candidateFileName(name string, index int) string {
	if index == 0 {
		return name
	}
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	if base == "" {
		base, ext = name, ""
	}
	return fmt.Sprintf("%s (%d)%s", base, index, ext)
}

// commitReceivedFile publishes tmpPath under a non-existing final name without
// ever overwriting an existing file. It first tries an atomic hard link, then
// falls back to an exclusive-create copy for filesystems without hard links.
func commitReceivedFile(dir, name, tmpPath string) (string, error) {
	for i := 0; i < 10000; i++ {
		dst := filepath.Join(dir, candidateFileName(name, i))
		err := os.Link(tmpPath, dst)
		if err == nil {
			_ = os.Remove(tmpPath)
			return dst, nil
		}
		if errors.Is(err, fs.ErrExist) || os.IsExist(err) {
			continue
		}
		return commitByCopy(dir, name, tmpPath, i)
	}
	return "", errors.New("too many files with the same name")
}

func commitByCopy(dir, name, tmpPath string, start int) (string, error) {
	in, err := os.Open(tmpPath)
	if err != nil {
		return "", err
	}
	defer in.Close()
	for i := start; i < 10000; i++ {
		dst := filepath.Join(dir, candidateFileName(name, i))
		out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, fs.ErrExist) || os.IsExist(err) {
				continue
			}
			return "", err
		}
		_, copyErr := io.Copy(out, in)
		syncErr := out.Sync()
		closeErr := out.Close()
		if copyErr != nil || syncErr != nil || closeErr != nil {
			_ = os.Remove(dst)
			if copyErr != nil {
				return "", copyErr
			}
			if syncErr != nil {
				return "", syncErr
			}
			return "", closeErr
		}
		_ = os.Remove(tmpPath)
		return dst, nil
	}
	return "", errors.New("too many files with the same name")
}
