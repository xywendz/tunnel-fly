//go:build windows

// Command tunnel-visitor-svc is the Windows LocalSystem visitor service that owns
// the WinTUN adapter, split routes and host traffic proxy engine. The unprivileged
// Wails3 GUI controls it over the local named pipe (tunnel-client/pkg/ipc).
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"gopkg.in/yaml.v3"

	"tunnel-client/pkg/ipc"
	"tunnel-client/pkg/protocol"
	"tunnel-client/pkg/visitor"
)

const serviceName = "TunnelFlyVisitor"

const restrictedConfigSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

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

func runInteractive(path string) {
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
	mu       sync.Mutex
	path     string
	engine   *visitor.Engine
	cfg      *visitor.Config
	raw      *ipc.Config
	stopCh   chan struct{}
	stopOnce sync.Once
}

func newController(path string) *controller {
	return &controller{path: path, stopCh: make(chan struct{})}
}

func (c *controller) stopIPC() { c.stopOnce.Do(func() { close(c.stopCh) }) }

func (c *controller) shutdown() {
	c.stopIPC()
	c.mu.Lock()
	defer c.mu.Unlock()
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
	if c.engine != nil {
		_ = c.engine.Stop()
		c.engine = nil
	}
	e, err := visitor.New(cfg)
	if err != nil {
		return ipc.Response{OK: false, Message: fmt.Sprintf("init visitor failed: %v", err)}
	}
	if err := e.Start(); err != nil {
		_ = e.Stop()
		return ipc.Response{OK: false, Message: fmt.Sprintf("start visitor failed: %v", err)}
	}
	c.engine = e
	c.cfg = cfg
	c.raw = raw
	return ipc.Response{OK: true, Message: "host proxy started", Status: c.statusLocked()}
}

func (c *controller) statusLocked() *ipc.Status {
	st := &ipc.Status{Running: c.engine != nil}
	if c.cfg != nil {
		st.Mode = c.cfg.Mode
		st.Server = c.cfg.Server.Address
	}
	if c.engine != nil {
		st.RouteCount = len(c.engine.Routes())
		st.LocalAddrs = c.engine.LocalAddrs()
		if c.engine.Stack() != nil {
			st.TUN = "active"
		}
	}
	return st
}

func (c *controller) routesLocked() []protocol.Route {
	if c.engine == nil {
		return nil
	}
	return c.engine.Routes()
}

func (c *controller) handle(req ipc.Request) ipc.Response {
	switch req.Action {
	case "status":
		c.mu.Lock()
		defer c.mu.Unlock()
		return ipc.Response{OK: true, Status: c.statusLocked(), Routes: c.routesLocked()}
	case "routes":
		c.mu.Lock()
		defer c.mu.Unlock()
		return ipc.Response{OK: true, Routes: c.routesLocked()}
	case "start":
		if req.Config == nil {
			return ipc.Response{OK: false, Message: "config is required"}
		}
		cfg, err := req.Config.ToVisitorConfig()
		if err != nil {
			return ipc.Response{OK: false, Message: err.Error()}
		}
		if err := writeRestrictedConfig(c.path, cfg); err != nil {
			return ipc.Response{OK: false, Message: fmt.Sprintf("save config failed: %v", err)}
		}
		return c.startConfig(cfg, req.Config)
	case "stop":
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.engine != nil {
			_ = c.engine.Stop()
			c.engine = nil
		}
		return ipc.Response{OK: true, Message: "stopped", Status: c.statusLocked()}
	case "cleanup_routes":
		if err := visitor.CleanupRoutesFromFile(); err != nil {
			return ipc.Response{OK: false, Message: err.Error()}
		}
		return ipc.Response{OK: true, Message: "routes cleaned up"}
	default:
		return ipc.Response{OK: false, Message: "unknown action: " + req.Action}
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
