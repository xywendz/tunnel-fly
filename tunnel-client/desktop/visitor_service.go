package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"tunnel-client/pkg/ipc"
)

// VisitorService controls the privileged LocalSystem visitor service over the
// local named pipe. The GUI itself never requires administrator privileges.
type VisitorService struct {
	sys *SystemService
}

func (s *VisitorService) setSystem(sys *SystemService) { s.sys = sys }

func callIPC(req ipc.Request) ServiceResult {
	c, err := ipc.Dial()
	if err != nil {
		return ServiceResult{
			OK:      false,
			Message: "无法连接特权服务 TunnelFlyVisitor，请先以管理员权限安装并启动服务（访问端页面可一键安装或复制命令）：" + err.Error(),
		}
	}
	defer c.Close()
	resp, err := c.Call(req)
	if err != nil {
		return ServiceResult{OK: false, Message: fmt.Sprintf("IPC 调用失败: %v", err)}
	}
	return ServiceResult{
		OK: resp.OK, Message: resp.Message,
		Status: resp.Status, Routes: resp.Routes,
	}
}

func (s *VisitorService) GetStatus() ServiceResult {
	return callIPC(ipc.Request{Action: "status"})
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
	return callIPC(ipc.Request{Action: "start", Config: cfg})
}

func (s *VisitorService) Stop() ServiceResult {
	return callIPC(ipc.Request{Action: "stop"})
}

func (s *VisitorService) CleanupRoutes() ServiceResult {
	return callIPC(ipc.Request{Action: "cleanup_routes"})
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
	// Stop/delete any stale registration first so the command is idempotent.
	return fmt.Sprintf(
		`sc.exe stop TunnelFlyVisitor >nul 2>nul & sc.exe delete TunnelFlyVisitor >nul 2>nul & sc.exe create TunnelFlyVisitor binPath= "%s --config %s" start= auto obj= LocalSystem && sc.exe start TunnelFlyVisitor`,
		svc, strings.ReplaceAll(ipc.ConfigPath, `"`, `\"`))
}
