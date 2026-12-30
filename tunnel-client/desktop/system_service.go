package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"tunnel-client/pkg/protocol"
	"tunnel-client/pkg/transport"
)

// SystemService owns the machine-wide server address, TLS settings and user
// login session. The single controlled-end agent and the visitor share these
// settings; tokens are configured for the local agent and visitor targets.
type SystemService struct {
	mu             sync.Mutex
	app            *application.App
	sys            SystemConfig
	password       string
	role           string
	loggedIn       bool
	end            ControlledEnd
	visitor        VisitorConfig
	visitorTargets VisitorTargets
	onLogout       func()
}

func (s *SystemService) setApp(app *application.App) { s.app = app }

// Load restores persisted settings into memory.
func (s *SystemService) Load() SystemConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	sys, password, end, vis, targets, err := LoadConfig()
	if err != nil {
		if s.app != nil {
			s.app.Event.Emit("log", "[System] 读取配置失败: "+err.Error())
		}
		return s.sys
	}
	s.sys = sys
	s.password = password
	s.end = end
	s.visitor = vis
	s.visitorTargets = targets
	s.emitStatusLocked()
	return s.sys
}

// Save persists system settings (server address / TLS / remember preference).
func (s *SystemService) Save(sys SystemConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(sys.ServerAddress) == "" {
		return fmt.Errorf("服务端地址不能为空")
	}
	s.sys = sys
	if err := s.persistLocked(); err != nil {
		return err
	}
	s.emitStatusLocked()
	return nil
}

// Login authenticates the user against the configured server. It is a user
// login action, independent of any controlled-end token.
func (s *SystemService) Login(username, password string) (LoginResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	username = strings.TrimSpace(username)
	if s.sys.ServerAddress == "" || username == "" || password == "" {
		return LoginResult{OK: false, Message: "请先填写服务端地址、用户名和密码"}, nil
	}
	tlsCfg, err := transport.ClientTLSConfig(nil, false)
	if err != nil {
		return LoginResult{OK: false, Message: "TLS 配置失败: " + err.Error()}, nil
	}
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	client := &http.Client{Transport: transport.HTTPClient(tlsCfg).Transport, Timeout: 15 * time.Second}
	resp, err := client.Post(transport.HTTPBase(s.sys.ServerAddress)+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		return LoginResult{OK: false, Message: "连接服务端失败: " + err.Error()}, nil
	}
	defer resp.Body.Close()
	var out struct {
		Code    uint32 `json:"code"`
		Message string `json:"message"`
		Data    struct {
			AccessToken string `json:"access_token"`
			Role        string `json:"role"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return LoginResult{OK: false, Message: "服务端响应异常: " + err.Error()}, nil
	}
	if out.Code != 0 || out.Data.AccessToken == "" {
		return LoginResult{OK: false, Message: "登录失败: " + out.Message}, nil
	}
	s.loggedIn = true
	s.role = out.Data.Role
	s.sys.Username = username
	s.password = password
	if err := s.persistLocked(); err != nil {
		return LoginResult{OK: false, Message: "保存登录状态失败: " + err.Error()}, nil
	}
	s.emitStatusLocked()
	return LoginResult{OK: true, Role: out.Data.Role, Message: "登录成功"}, nil
}

// Logout clears the in-memory user session.
func (s *SystemService) Logout() {
	s.mu.Lock()
	s.loggedIn = false
	s.password = ""
	s.role = ""
	_ = s.persistLocked()
	s.emitStatusLocked()
	s.mu.Unlock()
	if s.onLogout != nil {
		s.onLogout()
	}
}

// Status returns the current user login state.
func (s *SystemService) Status() SystemStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked()
}

func (s *SystemService) statusLocked() SystemStatus {
	return SystemStatus{LoggedIn: s.loggedIn, Username: s.sys.Username, Role: s.role}
}

// GetEnd returns the single controlled-end configuration of this client.
func (s *SystemService) GetEnd() ControlledEnd {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.end
	out.Routes = append([]protocol.Route(nil), s.end.Routes...)
	return out
}

// SaveEnd persists the single controlled-end configuration (token DPAPI-encrypted).
func (s *SystemService) SaveEnd(end ControlledEnd) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.end = end
	return s.persistLocked()
}

// GetVisitor returns the visitor engine parameters.
func (s *SystemService) GetVisitor() VisitorConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.visitor
}

// SaveVisitor persists visitor engine parameters.
func (s *SystemService) SaveVisitor(v VisitorConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.visitor = v
	return s.persistLocked()
}

// GetVisitorTargets returns all visitor-side named controlled ends and the
// currently selected target.
func (s *SystemService) GetVisitorTargets() VisitorTargets {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := VisitorTargets{Selected: s.visitorTargets.Selected, Targets: make([]VisitorTarget, len(s.visitorTargets.Targets))}
	copy(out.Targets, s.visitorTargets.Targets)
	return out
}

// SaveVisitorTargets persists visitor-side named controlled ends (each token is
// DPAPI-encrypted on disk).
func (s *SystemService) SaveVisitorTargets(vt VisitorTargets) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.visitorTargets = vt
	if len(vt.Targets) > 0 {
		found := false
		for _, t := range vt.Targets {
			if t.ID == vt.Selected {
				found = true
				break
			}
		}
		if !found {
			s.visitorTargets.Selected = vt.Targets[0].ID
		}
	} else {
		s.visitorTargets.Selected = ""
	}
	return s.persistLocked()
}

// systemSnapshot is used internally by AgentService and VisitorService.
type systemSnapshot struct {
	sys            SystemConfig
	username       string
	password       string
	loggedIn       bool
	visitor        VisitorConfig
	visitorTargets VisitorTargets
}

func (s *SystemService) snapshot() systemSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return systemSnapshot{
		sys: s.sys, username: s.sys.Username, password: s.password,
		loggedIn: s.loggedIn, visitor: s.visitor, visitorTargets: s.visitorTargets,
	}
}

func (s *SystemService) persistLocked() error {
	return SaveConfig(s.sys, s.password, s.end, s.visitor, s.visitorTargets)
}

func (s *SystemService) emitStatusLocked() {
	if s.app != nil {
		s.app.Event.Emit("system-status", s.statusLocked())
	}
}
