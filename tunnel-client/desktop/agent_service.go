package main

import (
	"crypto/rand"
	"encoding/hex"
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
	gen   uint64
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

// startAfterLogin brings the controlled-end agent online right after a
// successful user login. Without a saved pairing token it generates and
// persists one so the client can be paired from the visitor page.
func (s *AgentService) startAfterLogin(epoch uint64) {
	end := s.sys.GetEnd()
	if strings.TrimSpace(end.Token) == "" {
		tok, err := randomAgentToken()
		if err != nil {
			s.emit("[Agent] 生成配对 token 失败: " + err.Error())
			return
		}
		end.Token = tok
		if err := s.sys.SaveEnd(end); err != nil {
			s.emit("[Agent] 保存配对 token 失败: " + err.Error())
			return
		}
	}
	if err := s.start(end, epoch); err != nil && s.sys.sessionEpoch() == epoch {
		s.emit("[Agent] 登录后自动上线失败: " + err.Error())
	}
}

func (s *AgentService) emit(line string) {
	if s.app != nil {
		s.app.Event.Emit("log", line)
	}
}

func randomAgentToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "tkn_" + hex.EncodeToString(b), nil
}

// Start starts the local controlled-end agent with its token and route declarations.
func (s *AgentService) Start(end ControlledEnd) error {
	return s.start(end, 0)
}

func (s *AgentService) start(end ControlledEnd, epoch uint64) error {
	s.mu.Lock()
	s.gen++
	gen := s.gen
	snap := s.sys.snapshot()
	if !snap.loggedIn {
		s.mu.Unlock()
		return errNotLoggedIn
	}
	if strings.TrimSpace(end.Token) == "" {
		s.mu.Unlock()
		return errTokenMissing
	}
	if snap.sys.ServerAddress == "" {
		s.mu.Unlock()
		return errors.New("请先在系统配置中填写服务端地址")
	}
	if s.agent != nil {
		s.agent.Stop()
		s.agent = nil
	}
	app := s.app
	s.mu.Unlock()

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
	if app != nil {
		a.SetLogger(slog.New(slog.NewTextHandler(&eventWriter{app: app, tag: "Agent[" + name + "]"}, nil)))
	}
	s.emit("[Agent] 正在启动被控端")
	a.Start()
	// Verify the agent actually registered on the server before reporting
	// success. Otherwise the GUI would say "已启动" while the server's client
	// list stays empty (e.g. invalid token or unreachable server). Do not hold
	// s.mu while waiting so Status() polling stays responsive.
	if err := a.WaitConnected(8 * time.Second); err != nil {
		a.Stop()
		s.emit("[Agent] 被控端启动失败: " + err.Error())
		return fmt.Errorf("被控端连接服务端失败: %w", err)
	}
	s.mu.Lock()
	if s.gen != gen || (epoch != 0 && s.sys.sessionEpoch() != epoch) {
		s.mu.Unlock()
		a.Stop()
		return errors.New("登录会话已变化，放弃本次自动上线")
	}
	if s.agent != nil {
		s.agent.Stop()
	}
	s.agent = a
	s.gen++
	clientID := a.ClientID()
	s.mu.Unlock()
	if epoch != 0 {
		s.emit(fmt.Sprintf("[Agent] 登录成功，已自动上线（ClientID #%d）", clientID))
	}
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
