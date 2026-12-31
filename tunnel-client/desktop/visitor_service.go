package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"tunnel-client/internal/ipc"
)

// VisitorService controls the privileged LocalSystem visitor service over the
// local named pipe. The GUI itself never requires administrator privileges.
type VisitorService struct {
	sys    *SystemService
	app    *application.App
	mu     sync.Mutex
	logSeq uint64
}

func (s *VisitorService) setSystem(sys *SystemService) { s.sys = sys }
func (s *VisitorService) setApp(app *application.App)  { s.app = app }

// call sends an IPC request with the current log cursor and forwards any new
// service log lines to the GUI's "实时日志" event stream.
func (s *VisitorService) call(req ipc.Request) ServiceResult {
	s.mu.Lock()
	req.Since = s.logSeq
	s.mu.Unlock()
	res, seq := callIPC(req)
	s.mu.Lock()
	if seq > s.logSeq {
		s.logSeq = seq
	}
	s.mu.Unlock()
	if len(res.Logs) > 0 && s.app != nil {
		for _, line := range res.Logs {
			s.app.Event.Emit("log", "[Visitor] "+line)
		}
	}
	return res
}

func callIPC(req ipc.Request) (ServiceResult, uint64) {
	// The privileged service's named pipe is briefly unavailable while it is
	// being installed/restarted (e.g. right after "一键安装服务"). Retry
	// transient failures and never surface the raw "No process is on the other
	// end of the pipe" error to the user.
	var lastErr error
	for i := 0; i < 4; i++ {
		c, err := ipc.Dial()
		if err == nil {
			resp, callErr := c.Call(req)
			_ = c.Close()
			if callErr == nil {
				return ServiceResult{
					OK: resp.OK, Message: resp.Message,
					Status: resp.Status, Routes: resp.Routes,
					Logs: resp.Logs,
				}, resp.LogSeq
			}
			lastErr = callErr
			if !ipc.IsTransientPipeError(callErr) {
				return ServiceResult{OK: false, Message: fmt.Sprintf("IPC 调用失败: %v", callErr)}, 0
			}
		} else {
			lastErr = err
			if !ipc.IsTransientPipeError(err) {
				return ServiceResult{OK: false, Message: "无法连接特权服务 TunnelFlyVisitor：" + err.Error()}, 0
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	msg := "特权服务 TunnelFlyVisitor 尚未就绪或正在重启，请稍后重试；若仍未启动，请点击「一键安装服务」或手动执行安装命令"
	if lastErr != nil {
		msg += "（" + lastErr.Error() + "）"
	}
	return ServiceResult{OK: false, Message: msg}, 0
}

func (s *VisitorService) GetStatus() ServiceResult {
	return s.call(ipc.Request{Action: "status"})
}

// StartTarget connects the visitor to the named controlled end selected on the
// visitor page. The privileged service connects one target at a time; starting
// another target automatically stops the previous connection.
func (s *VisitorService) StartTarget(targetID string) ServiceResult {
	snap := s.sys.snapshot()
	if !snap.loggedIn {
		return ServiceResult{OK: false, Message: "请先登录用户账号"}
	}
	if targetID == "" {
		targetID = snap.visitorTargets.Selected
	}
	var token string
	found := false
	for _, t := range snap.visitorTargets.Targets {
		if t.ID == targetID {
			token = t.Token
			found = true
			break
		}
	}
	if !found || strings.TrimSpace(token) == "" {
		return ServiceResult{OK: false, Message: "未找到该被控端或 token 为空，请先在访问端页面添加名称与 token"}
	}
	if snap.sys.ServerAddress == "" || snap.username == "" || snap.password == "" {
		return ServiceResult{OK: false, Message: "请先在系统配置中设置服务端地址并登录用户账号"}
	}
	vc := snap.visitor
	cfg := &ipc.Config{
		ServerAddress:      snap.sys.ServerAddress,
		Username:           snap.username,
		Password:           snap.password,
		Token:              token,
		TargetID:           targetID,
		Mode:               vc.Mode,
		TunName:            vc.TunName,
		VirtualIP:          vc.VirtualIP,
		MTU:                vc.MTU,
		ConflictPolicy:     vc.ConflictPolicy,
		FailClosed:         vc.FailClosed,
		MaxStreams:         vc.MaxStreams,
		NewStreamsPerSec:   vc.NewStreamsPerSec,
	}
	for _, ll := range vc.LocalListeners {
		cfg.LocalListeners = append(cfg.LocalListeners, ipc.LocalListener{Listen: ll.Listen, Target: ll.Target})
	}
	return s.call(ipc.Request{Action: "start", Config: cfg})
}

func (s *VisitorService) Stop() ServiceResult {
	return s.call(ipc.Request{Action: "stop"})
}

func (s *VisitorService) CleanupRoutes() ServiceResult {
	return s.call(ipc.Request{Action: "cleanup_routes"})
}

// InstallCommand returns an elevated command to (re)install and start the
// privileged service. The service binary must sit next to the GUI executable.
func (s *VisitorService) InstallCommand() string {
	exe, err := os.Executable()
	if err != nil {
		exe = `C:\Program Files\TunnelFly\TunnelFly.exe`
	}
	dir := filepath.Dir(exe)
	svc := filepath.Join(dir, "tunnel-visitor-svc.exe")
	for _, name := range []string{"tunnel-visitor-svc.exe", "tunnel-visitor-svc-windows-amd64.exe"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			svc = filepath.Join(dir, name)
			break
		}
	}
	// WinTUN's DLL is loaded from the service executable's directory, not the
	// GUI's. Copy it alongside the service binary when they live in different
	// folders. The service also embeds the DLL as a fallback.
	copyDLL := ""
	dll := filepath.Join(dir, "wintun.dll")
	svcDLL := filepath.Join(filepath.Dir(svc), "wintun.dll")
	if _, err := os.Stat(dll); err == nil && !strings.EqualFold(dll, svcDLL) {
		copyDLL = fmt.Sprintf(`if not exist "%s" copy /Y "%s" "%s" >nul 2>nul & `, svcDLL, dll, svcDLL)
	}
	// Stop/delete any stale registration first so the command is idempotent.
	return fmt.Sprintf(
		`%ssc.exe stop TunnelFlyVisitor >nul 2>nul & sc.exe delete TunnelFlyVisitor >nul 2>nul & sc.exe create TunnelFlyVisitor binPath= "%s --config %s" start= auto obj= LocalSystem && sc.exe start TunnelFlyVisitor`,
		copyDLL, svc, strings.ReplaceAll(ipc.ConfigPath, `"`, `\"`))
}
