package main

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"tunnel-client/internal/agent"
	"tunnel-client/internal/protocol"
)

type eventWriter struct {
	app *application.App
	tag string
}

func (w *eventWriter) Write(p []byte) (int, error) {
	if w.app != nil {
		for _, line := range strings.Split(strings.TrimSpace(string(p)), "\n") {
			if line != "" {
				w.app.Event.Emit("log", "["+w.tag+"] "+line)
			}
		}
	}
	return len(p), nil
}

// AgentService runs the single controlled-end agent on this client. One client
// owns exactly one agent; it only needs the shared server address, auto-
// generates its host ID on first start, and requires the pairing token to be
// configured (config.json / agent page) before it can start.
type AgentService struct {
	mu    sync.Mutex
	app   *application.App
	sys   *SystemService
	agent *agent.Agent
	gen   uint64
}

func (s *AgentService) setApp(app *application.App)  { s.app = app }
func (s *AgentService) setSystem(sys *SystemService) { s.sys = sys }

// Status returns the runtime status of the local controlled-end agent.
func (s *AgentService) Status() ControlledEndStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := ControlledEndStatus{Detail: "未运行"}
	if s.sys != nil {
		end := s.sys.GetEnd()
		st.HostID = end.HostID
		st.Token = end.Token
	}
	if s.agent != nil {
		st.Running = true
		st.ClientID = s.agent.ClientID()
		st.ReceiveDir = s.agent.ReceiveDir()
		st.HostID = s.agent.HostID()
		st.Token = s.agent.Token()
		if st.ClientID != 0 {
			st.Detail = "已连接服务端"
		} else {
			st.Error = s.agent.LastError()
			if st.Error != "" {
				st.Detail = st.Error
			} else {
				st.Detail = "连接中（正在自动重连）"
			}
		}
	}
	return st
}

// ensureIdentityLocked fills in a missing host ID (auto-generated and persisted
// through SystemService) and validates the pairing token, which must already be
// configured in the config file / agent page. s.mu must be held.
func (s *AgentService) ensureIdentityLocked(end ControlledEnd) (ControlledEnd, error) {
	if s.sys == nil {
		return end, errors.New("system service unavailable")
	}
	cur := s.sys.GetEnd()
	if strings.TrimSpace(end.HostID) == "" {
		end.HostID = cur.HostID
	}
	if strings.TrimSpace(end.Token) == "" {
		end.Token = cur.Token
	}
	changed := false
	if strings.TrimSpace(end.HostID) == "" {
		id, err := protocol.NewHostID()
		if err != nil {
			return end, err
		}
		end.HostID = id
		changed = true
	} else {
		norm, err := protocol.NormalizeHostID(end.HostID)
		if err != nil {
			return end, errors.New("主机ID格式无效: " + err.Error())
		}
		if norm != end.HostID {
			end.HostID = norm
			changed = true
		}
	}
	end.Token = strings.TrimSpace(end.Token)
	if end.Token == "" {
		return end, errors.New("未配置配对 token：请在配置文件中配置 client.token 后再启动被控端")
	}
	if changed {
		if err := s.sys.SaveEnd(end); err != nil {
			return end, fmt.Errorf("保存被控端身份失败: %w", err)
		}
	}
	return end, nil
}

func (s *AgentService) emit(line string) {
	if s.app != nil {
		s.app.Event.Emit("log", line)
	}
}

// Start starts the local controlled-end agent with its token and route declarations.
func (s *AgentService) Start(end ControlledEnd) error {
	return s.start(end)
}

// AutoStart brings the controlled end online on app launch when a saved
// configuration exists. The agent does not require any user login.
func (s *AgentService) AutoStart() {
	go func() {
		if s.sys == nil {
			return
		}
		snap := s.sys.snapshot()
		if !snap.configured || strings.TrimSpace(snap.sys.ServerAddress) == "" {
			return
		}
		s.mu.Lock()
		running := s.agent != nil
		s.mu.Unlock()
		if running {
			return
		}
		if err := s.start(s.sys.GetEnd()); err != nil {
			s.emit("[Agent] 自动上线失败: " + err.Error())
		}
	}()
}

// Restart stops the current agent (if any) and starts it again with the latest
// server address / configuration.
func (s *AgentService) Restart() {
	s.Stop()
	s.AutoStart()
}

func (s *AgentService) start(end ControlledEnd) error {
	s.mu.Lock()
	s.gen++
	gen := s.gen
	if s.sys == nil {
		s.mu.Unlock()
		return errors.New("system service unavailable")
	}
	snap := s.sys.snapshot()
	if strings.TrimSpace(snap.sys.ServerAddress) == "" {
		s.mu.Unlock()
		return errors.New("请先在系统配置中填写服务端地址")
	}
	var err error
	end, err = s.ensureIdentityLocked(end)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	if s.agent != nil {
		s.agent.Stop()
		s.agent = nil
	}
	app := s.app
	s.mu.Unlock()

	cfg := &agent.Config{}
	cfg.Server.Address = snap.sys.ServerAddress
	cfg.Client.HostID = end.HostID
	cfg.Client.Token = end.Token
	name := strings.TrimSpace(end.Name)
	if name == "" {
		name = "windows-desktop"
	}
	cfg.Client.Name = name
	cfg.FileTransfer.ReceiveDir = strings.TrimSpace(end.ReceiveDir)
	for _, r := range end.Routes {
		if r.CIDR != "" {
			cfg.Routes = append(cfg.Routes, protocol.Route{
				Name: r.Name, CIDR: r.CIDR, PortPolicy: r.PortPolicy,
				Ports: r.Ports, Enabled: r.Enabled,
			})
		}
	}
	a, err := agent.New(cfg)
	if err != nil {
		return err
	}
	if app != nil {
		a.SetLogger(slog.New(slog.NewTextHandler(&eventWriter{app: app, tag: "Agent[" + name + "]"}, nil)))
	}
	s.emit("[Agent] 正在启动被控端")
	a.Start()
	// Verify the agent actually registered on the server before reporting
	// success. Do not hold s.mu while waiting so Status() polling stays
	// responsive.
	if err := a.WaitConnected(8 * time.Second); err != nil {
		a.Stop()
		s.emit("[Agent] 被控端启动失败: " + err.Error())
		return fmt.Errorf("被控端连接服务端失败: %w", err)
	}
	s.mu.Lock()
	if s.gen != gen {
		s.mu.Unlock()
		a.Stop()
		return errors.New("被控端启动已被新的操作取代")
	}
	if s.agent != nil {
		s.agent.Stop()
	}
	s.agent = a
	s.gen++
	s.mu.Unlock()
	s.emit(fmt.Sprintf("[Agent] 已上线（ClientID #%d，主机ID %s）", a.ClientID(), a.HostID()))
	return nil
}

// Stop stops the local controlled-end agent.
func (s *AgentService) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gen++
	if s.agent != nil {
		s.agent.Stop()
		s.agent = nil
	}
}
