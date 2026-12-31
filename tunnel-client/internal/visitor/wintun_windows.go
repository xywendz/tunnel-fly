//go:build windows && (amd64 || arm64)

package visitor

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// ensureWintunDLL makes sure wintun.dll sits next to the running executable.
// golang.zx2c4.com/wintun calls LoadLibraryEx("wintun.dll", ...,
// LOAD_LIBRARY_SEARCH_APPLICATION_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32), so neither
// the current working directory nor the GUI's folder is searched. Embedding the
// official DLL and deploying it here makes the privileged service self-contained
// and repairs installations that were missing the DLL.
func ensureWintunDLL() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate executable: %w", err)
	}
	target := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if b, err := os.ReadFile(target); err == nil && sha256.Sum256(b) == sha256.Sum256(embeddedWintunDLL) {
		return nil
	}
	// Preserve a user-supplied wintun.dll if it is loadable (e.g. a newer
	// official release); replace it only when it cannot be loaded.
	if canLoadWintunDLL() {
		return nil
	}
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, embeddedWintunDLL, 0o644); err != nil {
		return fmt.Errorf("写入 %s 失败: %w", target, err)
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("部署 %s 失败: %w", target, err)
	}
	if !canLoadWintunDLL() {
		return fmt.Errorf("%s 加载失败，请确认使用与系统架构匹配的官方 wintun.dll", target)
	}
	return nil
}

// canLoadWintunDLL uses the same lookup flags as golang.zx2c4.com/wintun.
func canLoadWintunDLL() bool {
	const flags = windows.LOAD_LIBRARY_SEARCH_APPLICATION_DIR | windows.LOAD_LIBRARY_SEARCH_SYSTEM32
	h, err := windows.LoadLibraryEx("wintun.dll", 0, flags)
	if err != nil {
		return false
	}
	_ = windows.FreeLibrary(h)
	return true
}

// wintunLoadHint turns the raw DLL load failure into an actionable message.
func wintunLoadHint(err error) error {
	if err == nil || !strings.Contains(err.Error(), "wintun.dll") {
		return err
	}
	exe, exeErr := os.Executable()
	dir := "特权服务所在目录"
	if exeErr == nil {
		dir = filepath.Dir(exe)
	}
	return fmt.Errorf("%w（请将与系统架构匹配的官方 wintun.dll 放到 %s，并以管理员/LocalSystem 权限运行以自动安装 WinTUN 驱动）", err, dir)
}
