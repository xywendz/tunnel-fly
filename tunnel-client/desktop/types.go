package main

import (
	"tunnel-client/internal/ipc"
	"tunnel-client/internal/protocol"
)

// SystemConfig holds machine-wide connection and user settings. The single
// controlled-end agent and the visitor share the same server and logged-in user.
// Password is the locally decrypted credential returned to the GUI so the login
// page can keep the username/password on this machine; SaveConfig never writes
// it in plaintext (only the DPAPI-encrypted password_enc is persisted).
type SystemConfig struct {
	ServerAddress string `json:"server_address"`
	Username      string `json:"username"`
	Password      string `json:"password,omitempty"`
	Remember      bool   `json:"remember"`
}

// SystemStatus is the runtime login state (never persisted).
type SystemStatus struct {
	LoggedIn bool   `json:"logged_in"`
	Username string `json:"username"`
	Role     string `json:"role"`
	Error    string `json:"error,omitempty"`
}

// LoginResult is returned by SystemService.Login.
type LoginResult struct {
	OK      bool   `json:"ok"`
	Role    string `json:"role"`
	Message string `json:"message"`
}

// ControlledEnd is the single controlled-end agent running on this client.
// Only name/token are required to run; routes are optional and reported to the
// server, which then dispatches them to the visitor.
type ControlledEnd struct {
	Name   string           `json:"name"`
	Token  string           `json:"token"`
	Routes []protocol.Route `json:"routes"`
}

// ControlledEndStatus is the runtime status of the local controlled-end agent.
type ControlledEndStatus struct {
	Running  bool   `json:"running"`
	ClientID uint32 `json:"client_id"`
	Detail   string `json:"detail"`
	Error    string `json:"error,omitempty"`
}

// VisitorTarget is a named controlled end on the visitor side, with its own
// token used to pair to that controlled end.
type VisitorTarget struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Token string `json:"token"`
}

// VisitorTargets holds all visitor-side controlled ends and the currently
// selected one (the privileged service connects one target at a time).
type VisitorTargets struct {
	Targets  []VisitorTarget `json:"targets"`
	Selected string          `json:"selected"`
}

// VisitorConfig holds the visitor engine parameters (the target token is
// supplied separately at start time).
type VisitorConfig struct {
	Mode             string              `json:"mode"`
	TunName          string              `json:"tun_name"`
	VirtualIP        string              `json:"virtual_ip"`
	MTU              int                 `json:"mtu"`
	ConflictPolicy   string              `json:"conflict_policy"`
	FailClosed       bool                `json:"fail_closed"`
	LocalListeners   []ipc.LocalListener `json:"local_listeners"`
	MaxStreams       int                 `json:"max_streams"`
	NewStreamsPerSec int                 `json:"new_streams_per_sec"`
}

// RuntimeStatus is emitted by the Agent/Visitor services on state changes.
type RuntimeStatus struct {
	Running    bool   `json:"running"`
	Detail     string `json:"detail"`
	ClientID   uint32 `json:"client_id"`
	RouteCount int    `json:"route_count"`
}

// ServiceResult is the response type returned by Visitor IPC calls.
type ServiceResult struct {
	OK      bool             `json:"ok"`
	Message string           `json:"message"`
	Status  *ipc.Status      `json:"status,omitempty"`
	Routes  []protocol.Route `json:"routes,omitempty"`
	Logs    []string         `json:"logs,omitempty"`
}

func defaultSystemConfig() SystemConfig {
	return SystemConfig{
		ServerAddress: "wss://127.0.0.1:8443",
		Remember:      true,
	}
}

func defaultVisitorConfig() VisitorConfig {
	return VisitorConfig{
		Mode:             "host_proxy",
		VirtualIP:        "198.18.0.2/15",
		MTU:              1420,
		ConflictPolicy:   "reject",
		FailClosed:       true,
		MaxStreams:       256,
		NewStreamsPerSec: 50,
	}
}
