package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"tunnel-client/desktop/internal/selfupdate"
	"tunnel-client/internal/ipc"
)

// VisitorService controls the privileged LocalSystem visitor service over the
// local named pipe. The GUI itself never requires administrator privileges.
type VisitorService struct {
	sys          *SystemService
	app          *application.App
	mu           sync.Mutex
	logSeq       uint64
	lastErr      string
	upgrading    bool
	upgradeTried string
	readyLogged  bool
}

func (s *VisitorService) setSystem(sys *SystemService) { s.sys = sys }
func (s *VisitorService) setApp(app *application.App)  { s.app = app }

// log writes a GUI-side line into the "实时日志" event stream so failures that
// happen before the privileged service is reached are still visible there.
func (s *VisitorService) log(line string) {
	if s.app != nil && line != "" {
		s.app.Event.Emit("log", "[Visitor] "+line)
	}
}

// logErrorOnce emits an error line only when its message changes; GetStatus()
// polls every 3s and would otherwise flood the log tab when the IPC pipe is
// down or the service is outdated.
func (s *VisitorService) logErrorOnce(action, message string) {
	if message == "" {
		return
	}
	s.mu.Lock()
	key := action + ": " + message
	if key == s.lastErr {
		s.mu.Unlock()
		return
	}
	s.lastErr = key
	s.mu.Unlock()
	s.log(action + "失败: " + message)
}

// nextLogCursor tracks the privileged service's log sequence. When the
// privileged service is reinstalled/restarted its sequence resets to 0; if the
// GUI kept its old cursor, LogSink.Since would drop every new line until the
// service emitted more lines than the old cursor.
func nextLogCursor(old, seq uint64, gotResponse bool) uint64 {
	if !gotResponse {
		return old
	}
	if seq < old {
		return 0
	}
	return seq
}

// call sends an IPC request with the current log cursor and forwards any new
// service log lines to the GUI's "实时日志" event stream.
func (s *VisitorService) call(req ipc.Request) ServiceResult {
	s.mu.Lock()
	req.Since = s.logSeq
	s.mu.Unlock()
	res, seq, gotResponse := callIPC(req)
	s.mu.Lock()
	s.logSeq = nextLogCursor(s.logSeq, seq, gotResponse)
	s.mu.Unlock()
	if len(res.Logs) > 0 && s.app != nil {
		for _, line := range res.Logs {
			s.app.Event.Emit("log", "[Visitor] "+line)
		}
	}
	return res
}

func callIPC(req ipc.Request) (ServiceResult, uint64, bool) {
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
					Logs: resp.Logs, Transfer: resp.Transfer,
				}, resp.LogSeq, true
			}
			lastErr = callErr
			if !ipc.IsTransientPipeError(callErr) {
				return ServiceResult{OK: false, Message: fmt.Sprintf("IPC 调用失败: %v", callErr)}, 0, false
			}
		} else {
			lastErr = err
			if !ipc.IsTransientPipeError(err) {
				return ServiceResult{OK: false, Message: "无法连接特权服务 TunnelFlyVisitor：" + err.Error()}, 0, false
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	msg := "特权服务 TunnelFlyVisitor 尚未就绪或正在重启，请稍后重试；若仍未启动，请点击「一键安装服务」或手动执行安装命令"
	if lastErr != nil {
		msg += "（" + lastErr.Error() + "）"
	}
	return ServiceResult{OK: false, Message: msg}, 0, false
}

// outdatedServiceMessage explains that the running privileged service predates
// the host_id + token pairing model and must be reinstalled from the GUI's
// directory before a visitor connection can succeed.
const outdatedServiceMessage = "特权服务 TunnelFlyVisitor 版本过旧（不支持主机ID + 配对 Token 认证），访问端会一直登录失败；请点击「一键安装服务 / 启动特权服务」更新特权服务后重试"

// serviceVersionCompatible reports whether a privileged service status supports
// the current visitor authentication protocol (host_id + token pairing).
func serviceVersionCompatible(st *ipc.Status) (bool, string) {
	if st == nil || st.AuthVersion < ipc.AuthProtocolVersion {
		return false, outdatedServiceMessage
	}
	return true, ""
}

// serviceBuildMatches reports whether the running privileged service was
// built from the same version as this GUI. A stale service binary has none of
// the newer log streaming / diagnostics code even when its auth protocol is
// compatible, so the real-time log tab would stay empty.
func serviceBuildMatches(st *ipc.Status) bool {
	return st != nil && st.Version == selfupdate.Version
}

func versionLabel(v string) string {
	if strings.TrimSpace(v) == "" {
		return "未知"
	}
	return v
}

// maybeAutoUpgrade re-registers and restarts the privileged service from the
// GUI's directory when it is running a stale binary. One attempt is made per
// (running, client) version pair so a declined UAC prompt does not loop.
func (s *VisitorService) maybeAutoUpgrade(runningVersion string) {
	key := selfupdate.Version + "|" + runningVersion
	s.mu.Lock()
	if s.upgrading || s.upgradeTried == key {
		s.mu.Unlock()
		return
	}
	s.upgrading = true
	s.upgradeTried = key
	s.mu.Unlock()
	s.log(fmt.Sprintf("检测到特权服务版本不一致（运行中 %s，当前客户端 %s），正在自动更新特权服务，请在 UAC 弹窗中确认",
		versionLabel(runningVersion), versionLabel(selfupdate.Version)))
	go func() {
		err := s.InstallService()
		s.mu.Lock()
		s.upgrading = false
		// The restarted service starts a fresh LogSink sequence; replay from 0
		// so its startup logs are not lost to a stale cursor.
		s.logSeq = 0
		s.mu.Unlock()
		if err != nil {
			s.log("自动更新特权服务失败: " + err.Error() + "；请点击「一键安装服务」手动更新后重试")
			return
		}
		s.mu.Lock()
		s.lastErr = ""
		s.mu.Unlock()
		s.log("特权服务已更新并就绪，正在重新拉取日志")
	}()
}

func (s *VisitorService) GetStatus() ServiceResult {
	res := s.call(ipc.Request{Action: "status"})
	if res.OK {
		s.mu.Lock()
		s.lastErr = ""
		s.mu.Unlock()
		if res.Status != nil && !s.readyLogged {
			s.readyLogged = true
			s.log(fmt.Sprintf("特权服务已就绪（版本 %s，认证协议 v%d）",
				versionLabel(res.Status.Version), res.Status.AuthVersion))
		}
		if ok, msg := serviceVersionCompatible(res.Status); !ok {
			res.OK = false
			res.Message = msg
			s.logErrorOnce("特权服务检查", msg)
			runVer := ""
			if res.Status != nil {
				runVer = res.Status.Version
			}
			s.maybeAutoUpgrade(runVer)
		} else if !serviceBuildMatches(res.Status) {
			runVer := res.Status.Version
			res.OK = false
			res.Message = fmt.Sprintf("特权服务版本较旧（运行中 %s，当前客户端 %s），缺少最新的连接诊断日志；正在自动更新特权服务，请在 UAC 弹窗中确认（如已取消请点击「一键安装服务」）",
				versionLabel(runVer), versionLabel(selfupdate.Version))
			s.logErrorOnce("特权服务版本检查", res.Message)
			s.maybeAutoUpgrade(runVer)
		}
	} else {
		s.logErrorOnce("IPC 状态查询", res.Message)
	}
	return res
}

// StartTarget connects the visitor to the named controlled end selected on the
// visitor page. The privileged service connects one target at a time; starting
// another target automatically stops the previous connection.
func (s *VisitorService) StartTarget(targetID string) ServiceResult {
	fail := func(msg string) ServiceResult {
		s.logErrorOnce("连接被控端", msg)
		return ServiceResult{OK: false, Message: msg}
	}
	snap := s.sys.snapshot()
	if !snap.loggedIn {
		return fail("请先登录用户账号")
	}
	if targetID == "" {
		targetID = snap.visitorTargets.Selected
	}
	var hostID, token, targetName string
	found := false
	for _, t := range snap.visitorTargets.Targets {
		if t.ID == targetID {
			hostID, token, targetName = t.HostID, t.Token, t.Name
			found = true
			break
		}
	}
	if !found || strings.TrimSpace(hostID) == "" || strings.TrimSpace(token) == "" {
		return fail("未找到该被控端或主机ID/配对 token 为空，请先在访问端页面填写主机ID与配对 token")
	}
	if snap.sys.ServerAddress == "" || snap.username == "" || snap.password == "" {
		return fail("请先在系统配置中设置服务端地址并登录用户账号")
	}
	label := strings.TrimSpace(targetName)
	if label == "" {
		label = targetID
	} else {
		label = fmt.Sprintf("%s（%s）", label, targetID)
	}
	s.log(fmt.Sprintf("正在连接被控端 %s，主机ID %s，服务端 %s", label, hostID, snap.sys.ServerAddress))
	// An outdated privileged service ignores host_id and would loop forever on
	// server-side "invalid host/token" errors; refuse up front with a fix hint.
	status := s.call(ipc.Request{Action: "status"})
	if !status.OK {
		s.logErrorOnce("连接被控端", status.Message)
		return status
	}
	if ok, msg := serviceVersionCompatible(status.Status); !ok {
		s.logErrorOnce("连接被控端", msg)
		s.maybeAutoUpgrade(status.Status.Version)
		return ServiceResult{OK: false, Message: msg, Logs: status.Logs}
	}
	if !serviceBuildMatches(status.Status) {
		runVer := status.Status.Version
		msg := fmt.Sprintf("特权服务版本较旧（运行中 %s，当前客户端 %s），无法记录本次连接诊断日志；正在自动更新特权服务，请在 UAC 弹窗中确认后重试",
			versionLabel(runVer), versionLabel(selfupdate.Version))
		s.logErrorOnce("连接被控端", msg)
		s.maybeAutoUpgrade(runVer)
		return ServiceResult{OK: false, Message: msg, Logs: status.Logs}
	}
	vc := snap.visitor
	cfg := &ipc.Config{
		ServerAddress:    snap.sys.ServerAddress,
		HostID:           hostID,
		Username:         snap.username,
		Password:         snap.password,
		Token:            token,
		TargetID:         targetID,
		Mode:             vc.Mode,
		TunName:          vc.TunName,
		VirtualIP:        vc.VirtualIP,
		MTU:              vc.MTU,
		ConflictPolicy:   vc.ConflictPolicy,
		FailClosed:       vc.FailClosed,
		MaxStreams:       vc.MaxStreams,
		NewStreamsPerSec: vc.NewStreamsPerSec,
	}
	for _, ll := range vc.LocalListeners {
		cfg.LocalListeners = append(cfg.LocalListeners, ipc.LocalListener{Listen: ll.Listen, Target: ll.Target})
	}
	res := s.call(ipc.Request{Action: "start", Config: cfg})
	if !res.OK {
		s.logErrorOnce("启动访问端代理", res.Message)
	} else {
		s.log("已下发访问端配置，正在后台连接服务端与被控端，详细结果见后续日志")
	}
	return res
}

func (s *VisitorService) Stop() ServiceResult {
	res := s.call(ipc.Request{Action: "stop"})
	if !res.OK {
		s.logErrorOnce("停止访问端代理", res.Message)
	}
	return res
}

func (s *VisitorService) CleanupRoutes() ServiceResult {
	res := s.call(ipc.Request{Action: "cleanup_routes"})
	if !res.OK {
		s.logErrorOnce("清理残留路由", res.Message)
	}
	return res
}

// SendFile asks the privileged visitor service to start sending a local file to
// the currently connected controlled end. The call returns immediately with the
// initial task status; progress is polled via GetFileTransfer.
func (s *VisitorService) SendFile(path string) ServiceResult {
	return s.call(ipc.Request{Action: "send_file", Path: path})
}

func (s *VisitorService) GetFileTransfer(id string) ServiceResult {
	return s.call(ipc.Request{Action: "file_status", TransferID: id})
}

func (s *VisitorService) CancelFileTransfer(id string) ServiceResult {
	return s.call(ipc.Request{Action: "cancel_file", TransferID: id})
}

// visitorServiceName is the Windows service name of the LocalSystem visitor.
const visitorServiceName = "TunnelFlyVisitor"

// StopServiceCommand returns an elevated command that stops the privileged
// visitor service. Stopping the service runs its shutdown path, which releases
// the WinTUN adapter and removes the split routes.
func (s *VisitorService) StopServiceCommand() string {
	return "sc.exe stop " + visitorServiceName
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
		`%ssc.exe stop %s >nul 2>nul & sc.exe delete %s >nul 2>nul & sc.exe create %s binPath= "%s --config %s" start= auto obj= LocalSystem && sc.exe start %s`,
		copyDLL, visitorServiceName, visitorServiceName, visitorServiceName, svc, strings.ReplaceAll(ipc.ConfigPath, `"`, `\"`), visitorServiceName)
}
