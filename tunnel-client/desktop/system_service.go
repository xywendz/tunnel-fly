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

	"tunnel-client/internal/protocol"
	"tunnel-client/internal/transport"
)

// SystemService owns the machine-wide server address, TLS settings and user
// login session. The single controlled-end agent and the visitor share these
// settings; tokens are configured for the local agent and visitor targets.
type SystemService struct {
	mu              sync.Mutex
	app             *application.App
	sys             SystemConfig
	password        string
	role            string
	loggedIn        bool
	loginError      string
	end             ControlledEnd
	visitor         VisitorConfig
	visitorTargets  VisitorTargets
	onServerChanged func()
	configured      bool
	epoch           uint64
}

func (s *SystemService) setApp(app *application.App) { s.app = app }

func (s *SystemService) emitLog(line string) {
	if s.app != nil {
		s.app.Event.Emit("log", "[System] "+line)
	}
}

// Load restores persisted settings (including the locally saved user
// credentials) into memory. The GUI uses them to log in automatically so the
// agent and visitor pages never need a second address or login form.
func (s *SystemService) Load() SystemConfig {
	s.mu.Lock()
	configured := configFileExists()
	sys, password, end, vis, targets, err := LoadConfig()
	if err != nil {
		s.mu.Unlock()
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
	s.loggedIn = false
	s.loginError = ""
	s.configured = configured
	s.emitStatusLocked()
	s.mu.Unlock()
	return s.sys
}

// Save persists system settings (server address / locally saved credentials).
// Changing the server address invalidates the runtime session; the GUI will
// re-authenticate automatically using the saved credentials.
func (s *SystemService) Save(sys SystemConfig) error {
	s.mu.Lock()
	addr := strings.TrimSpace(sys.ServerAddress)
	if addr == "" {
		s.mu.Unlock()
		return fmt.Errorf("服务端地址不能为空")
	}
	changed := addr != s.sys.ServerAddress
	wasConfigured := s.configured
	s.configured = true
	s.sys.ServerAddress = addr
	if u := strings.TrimSpace(sys.Username); u != "" {
		s.sys.Username = u
	}
	if sys.Password != "" {
		s.password = sys.Password
	}
	s.sys.Password = s.password
	s.sys.Remember = true
	if changed {
		s.loggedIn = false
		s.role = ""
		s.loginError = ""
		s.epoch++
	}
	if err := s.persistLocked(); err != nil {
		s.mu.Unlock()
		return err
	}
	s.emitStatusLocked()
	restartAgent := changed || !wasConfigured
	s.mu.Unlock()
	if restartAgent && s.onServerChanged != nil {
		s.onServerChanged()
	}
	return nil
}

// Login authenticates the user against the configured server and keeps the
// username/password locally (DPAPI-encrypted) so future starts log in silently.
func (s *SystemService) Login(username, password string) (LoginResult, error) {
	s.mu.Lock()
	username = strings.TrimSpace(username)
	s.sys.Username = username
	s.sys.Password = password
	s.password = password
	s.sys.Remember = true
	if s.sys.ServerAddress == "" || username == "" || password == "" {
		s.loggedIn = false
		s.role = ""
		s.loginError = "请先填写服务端地址、用户名和密码"
		_ = s.persistLocked()
		s.emitLog("登录失败: " + s.loginError)
		s.emitStatusLocked()
		s.mu.Unlock()
		return LoginResult{OK: false, Message: s.loginError}, nil
	}
	tlsCfg, err := transport.ClientTLSConfig(nil, false)
	if err != nil {
		s.loggedIn = false
		s.role = ""
		s.loginError = "TLS 配置失败: " + err.Error()
		_ = s.persistLocked()
		s.emitLog("登录失败: " + s.loginError)
		s.emitStatusLocked()
		s.mu.Unlock()
		return LoginResult{OK: false, Message: s.loginError}, nil
	}
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	client := &http.Client{Transport: transport.HTTPClient(tlsCfg).Transport, Timeout: 15 * time.Second}
	resp, err := client.Post(transport.HTTPBase(s.sys.ServerAddress)+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		s.loggedIn = false
		s.role = ""
		s.loginError = "连接服务端失败: " + err.Error()
		_ = s.persistLocked()
		s.emitLog("登录失败: " + s.loginError)
		s.emitStatusLocked()
		s.mu.Unlock()
		return LoginResult{OK: false, Message: s.loginError}, nil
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
		s.loggedIn = false
		s.role = ""
		s.loginError = "服务端响应异常: " + err.Error()
		_ = s.persistLocked()
		s.emitLog("登录失败: " + s.loginError)
		s.emitStatusLocked()
		s.mu.Unlock()
		return LoginResult{OK: false, Message: s.loginError}, nil
	}
	if out.Code != 0 || out.Data.AccessToken == "" {
		s.loggedIn = false
		s.role = ""
		s.loginError = "登录失败: " + out.Message
		_ = s.persistLocked()
		s.emitLog("登录失败: " + s.loginError)
		s.emitStatusLocked()
		s.mu.Unlock()
		return LoginResult{OK: false, Message: s.loginError}, nil
	}
	s.loggedIn = true
	s.role = out.Data.Role
	s.loginError = ""
	if err := s.persistLocked(); err != nil {
		s.mu.Unlock()
		return LoginResult{OK: false, Message: "保存登录状态失败: " + err.Error()}, nil
	}
	s.epoch++
	s.emitLog(fmt.Sprintf("登录成功（角色 %s，用户 %s）", out.Data.Role, username))
	s.emitStatusLocked()
	s.mu.Unlock()
	return LoginResult{OK: true, Role: out.Data.Role, Message: "登录成功"}, nil
}

// Logout clears the runtime user session and the locally saved password so
// the next start requires logging in again. The controlled-end agent keeps
// running because it no longer depends on a user login.
func (s *SystemService) Logout() {
	s.mu.Lock()
	s.loggedIn = false
	s.role = ""
	s.loginError = ""
	s.password = ""
	s.sys.Password = ""
	s.epoch++
	_ = s.persistLocked()
	s.emitStatusLocked()
	s.mu.Unlock()
}

func (s *SystemService) sessionEpoch() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epoch
}

// Status returns the current user login state.
func (s *SystemService) Status() SystemStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked()
}

func (s *SystemService) statusLocked() SystemStatus {
	return SystemStatus{
		LoggedIn:   s.loggedIn,
		Configured: s.configured,
		Username:   s.sys.Username,
		Role:       s.role,
		Error:      s.loginError,
	}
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
	configured     bool
	visitor        VisitorConfig
	visitorTargets VisitorTargets
}

func (s *SystemService) snapshot() systemSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return systemSnapshot{
		sys: s.sys, username: s.sys.Username, password: s.password,
		loggedIn: s.loggedIn, configured: s.configured,
		visitor: s.visitor, visitorTargets: s.visitorTargets,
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
