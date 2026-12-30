package main

import (
	"errors"
	"log/slog"
	"strings"
	"sync"

	"github.com/wailsapp/wails/v3/pkg/application"

	"tunnel-client/pkg/agent"
	"tunnel-client/pkg/protocol"
)

var (
	errNotLoggedIn  = errors.New("请先登录用户账号")
	errTokenMissing = errors.New("被控端 token 不能为空")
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
// owns exactly one agent, sharing the system server address and logged-in user.
type AgentService struct {
	mu    sync.Mutex
	app   *application.App
	sys   *SystemService
	agent *agent.Agent
}

func (s *AgentService) setApp(app *application.App)  { s.app = app }
func (s *AgentService) setSystem(sys *SystemService) { s.sys = sys }

// Status returns the runtime status of the local controlled-end agent.
func (s *AgentService) Status() ControlledEndStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := ControlledEndStatus{Detail: "未运行"}
	if s.agent != nil {
		st.Running = true
		st.ClientID = s.agent.ClientID()
		if st.ClientID != 0 {
			st.Detail = "已连接服务端"
		} else {
			st.Detail = "连接中（请核对服务端地址、登录凭据与 token）"
		}
	}
	return st
}

// Start starts the local controlled-end agent with its token and route declarations.
func (s *AgentService) Start(end ControlledEnd) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := s.sys.snapshot()
	if !snap.loggedIn {
		return errNotLoggedIn
	}
	if strings.TrimSpace(end.Token) == "" {
		return errTokenMissing
	}
	if snap.sys.ServerAddress == "" {
		return errors.New("请先在系统配置中填写服务端地址")
	}
	if s.agent != nil {
		s.agent.Stop()
		s.agent = nil
	}
	cfg := &agent.Config{}
	cfg.Server.Address = snap.sys.ServerAddress
	cfg.Auth.Username = snap.username
	cfg.Auth.Password = snap.password
	cfg.Auth.Token = end.Token
	name := strings.TrimSpace(end.Name)
	if name == "" {
		name = "windows-desktop"
	}
	cfg.Client.Name = name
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
	if s.app != nil {
		a.SetLogger(slog.New(slog.NewTextHandler(&eventWriter{app: s.app, tag: "Agent[" + name + "]"}, nil)))
	}
	a.Start()
	s.agent = a
	return nil
}

// Stop stops the local controlled-end agent.
func (s *AgentService) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.agent != nil {
		s.agent.Stop()
		s.agent = nil
	}
}
