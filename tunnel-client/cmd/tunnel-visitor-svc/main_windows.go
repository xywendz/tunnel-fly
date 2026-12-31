//go:build windows

// Command tunnel-visitor-svc is the Windows LocalSystem visitor service that owns
// the WinTUN adapter, split routes and host traffic proxy engine. The unprivileged
// Wails3 GUI controls it over the local named pipe (tunnel-client/internal/ipc).
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"gopkg.in/yaml.v3"

	"tunnel-client/internal/ipc"
	"tunnel-client/internal/protocol"
	"tunnel-client/internal/visitor"
)

const serviceName = "TunnelFlyVisitor"

const restrictedConfigSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

// serviceVersion is stamped at build time (-X main.serviceVersion=<version>)
// and reported over IPC so the GUI can detect a service binary left over from
// an older install.
var serviceVersion = "dev"

func main() {
	configPath := flag.String("config", ipc.ConfigPath, "path to visitor.yaml")
	flag.Parse()
	isService, err := svc.IsWindowsService()
	if err != nil {
		slog.Error("detect windows service failed", "err", err)
		os.Exit(1)
	}
	if !isService {
		runInteractive(*configPath)
		return
	}
	if err := svc.Run(serviceName, &visitorService{configPath: *configPath}); err != nil {
		slog.Error("windows service run failed", "err", err)
		os.Exit(1)
	}
}

// ensurePrivilegedInteractive prevents an interactive (non-service) copy from
// hijacking the LocalSystem service's named pipe or locking itself out of the
// restricted C:\ProgramData\TunnelFly\visitor.yaml config.
func ensurePrivilegedInteractive() error {
	if running, err := isServiceRunning(serviceName); err == nil && running {
		return fmt.Errorf("%s 服务已在运行，请通过 GUI 控制该服务，不要直接运行本程序", serviceName)
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		return fmt.Errorf("open process token: %w", err)
	}
	defer tok.Close()
	user, err := tok.GetTokenUser()
	if err != nil {
		return fmt.Errorf("query token user: %w", err)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err == nil && windows.EqualSid(user.User.Sid, systemSID) {
		return nil
	}
	if !tok.IsElevated() {
		return fmt.Errorf("需要 LocalSystem 或管理员权限：请通过 GUI「一键安装服务」启动 %s 服务，或在管理员终端运行本程序", serviceName)
	}
	return nil
}

func isServiceRunning(name string) (bool, error) {
	mgr, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, err
	}
	defer windows.CloseServiceHandle(mgr)
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, err
	}
	s, err := windows.OpenService(mgr, p, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false, err
	}
	defer windows.CloseServiceHandle(s)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(s, &st); err != nil {
		return false, err
	}
	return st.CurrentState == windows.SERVICE_RUNNING || st.CurrentState == windows.SERVICE_START_PENDING, nil
}

func runInteractive(path string) {
	if err := ensurePrivilegedInteractive(); err != nil {
		slog.Error("refuse to start visitor service interactively", "err", err)
		os.Exit(1)
	}
	ctrl := newController(path)
	defer ctrl.stopIPC()
	go func() {
		if err := ipc.Serve(ctrl.handle, ctrl.stopCh, slog.Default()); err != nil {
			slog.Error("IPC server stopped", "err", err)
		}
	}()
	if _, err := os.Stat(path); err == nil {
		if _, err := ctrl.startFromConfigFile(); err != nil {
			slog.Warn("initial start failed", "err", err)
		}
	} else {
		slog.Info("waiting for GUI configuration over named pipe", "pipe", ipc.PipeName)
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
	ctrl.shutdown()
}

type visitorService struct {
	configPath string
	ctrl       *controller
}

func (s *visitorService) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}
	s.ctrl = newController(s.configPath)
	go func() {
		if err := ipc.Serve(s.ctrl.handle, s.ctrl.stopCh, slog.Default()); err != nil {
			slog.Error("IPC server stopped", "err", err)
		}
	}()
	if _, err := os.Stat(s.configPath); err == nil {
		if _, err := s.ctrl.startFromConfigFile(); err != nil {
			slog.Warn("initial start failed", "err", err)
		}
	}
	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}
loop:
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				s.ctrl.shutdown()
				break loop
			}
		}
	}
	changes <- svc.Status{State: svc.Stopped}
	return false, 0
}

type controller struct {
	mu          sync.Mutex
	path        string
	engine      *visitor.Engine
	cfg         *visitor.Config
	raw         *ipc.Config
	logs        *ipc.LogSink
	stopCh      chan struct{}
	stopOnce    sync.Once
	transferSeq uint64
	transfer    *fileTransferTask
}

// logTee mirrors slog output to stderr, the IPC ring buffer and a bounded log
// file. Writes to the ring buffer always happen first and stderr errors are
// ignored: when running as a Windows service the process has no console and
// os.Stderr is an invalid handle, so a plain io.MultiWriter would abort on
// stderr and never record any log line for the GUI's "实时日志" tab.
type logTee struct {
	sink    io.Writer
	console io.Writer
	file    string
	mu      sync.Mutex
}

func (w *logTee) Write(p []byte) (int, error) {
	if w.sink != nil {
		_, _ = w.sink.Write(p)
	}
	if w.console != nil {
		_, _ = w.console.Write(p)
	}
	if w.file != "" {
		w.writeFile(p)
	}
	return len(p), nil
}

// writeFile mirrors log lines to C:\ProgramData\TunnelFly\visitor-service.log
// (best effort, capped at 1 MiB) so failures can still be diagnosed when the
// GUI is not connected to the IPC pipe.
func (w *logTee) writeFile(p []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f, err := os.OpenFile(w.file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	const maxLogSize = 1 << 20
	if st, err := f.Stat(); err == nil && st.Size()+int64(len(p)) > maxLogSize {
		_ = f.Truncate(0)
		_, _ = f.Seek(0, io.SeekStart)
	}
	_, _ = f.Write(p)
}

func newController(path string) *controller {
	sink := ipc.NewLogSink(400)
	// Windows services have no console; mirror all slog output into the IPC
	// ring buffer so connect/disconnect logs are visible in the GUI.
	tee := &logTee{
		sink:    sink,
		console: os.Stderr,
		file:    filepath.Join(filepath.Dir(ipc.ConfigPath), "visitor-service.log"),
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(tee, nil)))
	slog.Info("特权服务已启动", "pipe", ipc.PipeName, "version", serviceVersion, "auth_version", ipc.AuthProtocolVersion)
	return &controller{path: path, logs: sink, stopCh: make(chan struct{})}
}

func (c *controller) stopIPC() { c.stopOnce.Do(func() { close(c.stopCh) }) }

func (c *controller) shutdown() {
	c.stopIPC()
	slog.Info("特权服务正在停止")
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cancelActiveTransferLocked()
	if c.engine != nil {
		_ = c.engine.Stop()
		c.engine = nil
	}
}

func (c *controller) startFromConfigFile() (ipc.Response, error) {
	cfg, err := visitor.LoadConfig(c.path)
	if err != nil {
		return ipc.Response{}, err
	}
	return c.startConfig(cfg, nil), nil
}

func (c *controller) startConfig(cfg *visitor.Config, raw *ipc.Config) ipc.Response {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cancelActiveTransferLocked()
	if c.engine != nil {
		_ = c.engine.Stop()
		c.engine = nil
	}
	e, err := visitor.New(cfg)
	if err != nil {
		slog.Warn("访问端初始化失败", "err", err, "host_id", cfg.Auth.HostID, "server", cfg.Server.Address)
		return ipc.Response{OK: false, Message: fmt.Sprintf("init visitor failed: %v", err)}
	}
	targetID := ""
	if raw != nil {
		targetID = raw.TargetID
	}
	slog.Info("正在连接被控端，启动访问端代理",
		"target_host_id", cfg.Auth.HostID,
		"target_id", targetID,
		"server", cfg.Server.Address,
		"mode", cfg.Mode,
		"tun", cfg.TunName,
		"virtual_ip", cfg.VirtualIP,
		"mtu", cfg.MTU,
		"local_listeners", len(cfg.LocalListeners),
	)
	if err := e.Start(); err != nil {
		_ = e.Stop()
		slog.Warn("访问端启动失败", "err", err, "target_host_id", cfg.Auth.HostID, "server", cfg.Server.Address)
		return ipc.Response{OK: false, Message: fmt.Sprintf("start visitor failed: %v", err)}
	}
	c.engine = e
	c.cfg = cfg
	c.raw = raw
	slog.Info("访问端代理已启动，正在后台连接被控端",
		"target_host_id", cfg.Auth.HostID,
		"mode", cfg.Mode,
		"server", cfg.Server.Address,
		"tun", cfg.TunName,
		"virtual_ip", cfg.VirtualIP,
		"local_listeners", len(cfg.LocalListeners),
	)
	return ipc.Response{OK: true, Message: "host proxy started", Status: c.statusLocked()}
}

func (c *controller) statusLocked() *ipc.Status {
	st := &ipc.Status{
		Running:     c.engine != nil,
		Version:     serviceVersion,
		AuthVersion: ipc.AuthProtocolVersion,
	}
	if c.cfg != nil {
		st.Mode = c.cfg.Mode
		st.Server = c.cfg.Server.Address
	}
	if c.engine != nil {
		if c.raw != nil {
			st.TargetID = c.raw.TargetID
		}
		st.Connected = c.engine.Connected()
		st.RouteCount = len(c.engine.Routes())
		st.LocalAddrs = c.engine.LocalAddrs()
		if c.engine.Stack() != nil {
			st.TUN = "active"
		}
	}
	return st
}

func (c *controller) response(req ipc.Request, resp ipc.Response) ipc.Response {
	lines, seq := c.logs.Since(req.Since)
	resp.Logs = lines
	resp.LogSeq = seq
	return resp
}

func (c *controller) routesLocked() []protocol.Route {
	if c.engine == nil {
		return nil
	}
	return c.engine.Routes()
}

func (c *controller) handle(req ipc.Request, openFile ipc.FileOpener) ipc.Response {
	switch req.Action {
	case "status":
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.response(req, ipc.Response{OK: true, Status: c.statusLocked(), Routes: c.routesLocked()})
	case "routes":
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.response(req, ipc.Response{OK: true, Routes: c.routesLocked()})
	case "logs":
		return c.response(req, ipc.Response{OK: true})
	case "start":
		if req.Config == nil {
			return c.response(req, ipc.Response{OK: false, Message: "config is required"})
		}
		cfg, err := req.Config.ToVisitorConfig()
		if err != nil {
			return c.response(req, ipc.Response{OK: false, Message: err.Error()})
		}
		if err := writeRestrictedConfig(c.path, cfg); err != nil {
			slog.Warn("保存访问端配置失败", "path", c.path, "err", err)
			return c.response(req, ipc.Response{OK: false, Message: fmt.Sprintf("save config failed: %v", err)})
		}
		return c.response(req, c.startConfig(cfg, req.Config))
	case "stop":
		c.mu.Lock()
		defer c.mu.Unlock()
		c.cancelActiveTransferLocked()
		if c.engine != nil {
			_ = c.engine.Stop()
			c.engine = nil
			slog.Info("访问端代理已停止")
		}
		return c.response(req, ipc.Response{OK: true, Message: "stopped", Status: c.statusLocked()})
	case "send_file":
		return c.startFileTransfer(req, openFile)
	case "file_status":
		return c.fileTransferStatus(req)
	case "cancel_file":
		return c.cancelFileTransfer(req)
	case "cleanup_routes":
		if err := visitor.CleanupRoutesFromFile(); err != nil {
			return c.response(req, ipc.Response{OK: false, Message: err.Error()})
		}
		return c.response(req, ipc.Response{OK: true, Message: "routes cleaned up"})
	default:
		return c.response(req, ipc.Response{OK: false, Message: "unknown action: " + req.Action})
	}
}

func writeRestrictedConfig(path string, cfg *visitor.Config) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return fmt.Errorf("写入受限配置 %s 被拒绝，需要 LocalSystem 服务或管理员权限: %w", path, err)
		}
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(restrictedConfigSDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
}
