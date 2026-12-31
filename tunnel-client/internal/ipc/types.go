// Package ipc implements the JSON-line protocol over the Windows named pipe
// between the unprivileged Wails3 GUI and the LocalSystem visitor service.
package ipc

import (
	"fmt"
	"os"
	"strings"

	"tunnel-client/internal/protocol"
	"tunnel-client/internal/visitor"
)

const (
	PipeName   = `\\.\pipe\tunnel-fly-visitor`
	ConfigPath = `C:\ProgramData\TunnelFly\visitor.yaml`

	// SDDL grants full access to LocalSystem, Administrators and the
	// interactive logged-on user; the server additionally verifies that the
	// caller's token belongs to the active console session.
	PipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)"

	maxFrame = 1 << 20 // 1 MiB
)

// LocalListener is an optional local port-forwarding rule.
type LocalListener struct {
	Listen string `json:"listen" yaml:"listen"`
	Target string `json:"target" yaml:"target"`
}

// Config is sent by the GUI to the privileged visitor service on "start".
type Config struct {
	ServerAddress    string          `json:"server_address"`
	HostID           string          `json:"host_id"`
	Username         string          `json:"username"`
	Password         string          `json:"password"`
	Token            string          `json:"token"`
	TargetID         string          `json:"target_id,omitempty"`
	Mode             string          `json:"mode"`
	TunName          string          `json:"tun_name"`
	VirtualIP        string          `json:"virtual_ip"`
	MTU              int             `json:"mtu"`
	ConflictPolicy   string          `json:"conflict_policy"`
	FailClosed       bool            `json:"fail_closed"`
	MaxStreams       int             `json:"max_streams"`
	NewStreamsPerSec int             `json:"new_streams_per_sec"`
	LocalListeners   []LocalListener `json:"local_listeners,omitempty"`
}

// ToVisitorConfig validates the IPC config and converts it to the visitor engine config.
func (c *Config) ToVisitorConfig() (*visitor.Config, error) {
	if c == nil {
		return nil, fmt.Errorf("config is required")
	}
	if strings.TrimSpace(c.ServerAddress) == "" {
		return nil, fmt.Errorf("server address is required")
	}
	if strings.TrimSpace(c.Username) == "" || strings.TrimSpace(c.Password) == "" {
		return nil, fmt.Errorf("username and password are required")
	}
	if strings.TrimSpace(c.HostID) == "" {
		return nil, fmt.Errorf("host id is required")
	}
	if strings.TrimSpace(c.Token) == "" {
		return nil, fmt.Errorf("token is required")
	}
	out := &visitor.Config{
		Mode:             c.Mode,
		TunName:          c.TunName,
		VirtualIP:        c.VirtualIP,
		MTU:              c.MTU,
		ConflictPolicy:   c.ConflictPolicy,
		FailClosed:       c.FailClosed,
		MaxStreams:       c.MaxStreams,
		NewStreamsPerSec: c.NewStreamsPerSec,
	}
	out.Server.Address = c.ServerAddress
	out.Auth.HostID = c.HostID
	out.Auth.Username = c.Username
	out.Auth.Password = c.Password
	out.Auth.Token = c.Token
	for _, ll := range c.LocalListeners {
		out.LocalListeners = append(out.LocalListeners, visitor.LocalListener{Listen: ll.Listen, Target: ll.Target})
	}
	return out, nil
}

type Request struct {
	Action     string  `json:"action"`
	Config     *Config `json:"config,omitempty"`
	Since      uint64  `json:"since,omitempty"` // log cursor for incremental forwarding
	Path       string  `json:"path,omitempty"`  // send_file: local file chosen by the user
	TransferID string  `json:"transfer_id,omitempty"`
}

// FileOpener opens a local file using the named-pipe caller's identity rather
// than the LocalSystem service account, so send_file cannot read files the
// interactive user is not allowed to read.
type FileOpener func(path string) (*os.File, error)

// FileTransferStatus is the asynchronous send_file task snapshot returned over IPC.
type FileTransferStatus struct {
	ID           string `json:"id"`
	FileName     string `json:"file_name"`
	FileSize     int64  `json:"file_size"`
	BytesSent    int64  `json:"bytes_sent"`
	State        string `json:"state"` // running | completed | failed | cancelled
	Message      string `json:"message,omitempty"`
	SavedPath    string `json:"saved_path,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	Transport    string `json:"transport,omitempty"` // p2p | relay
	StartedAtMs  int64  `json:"started_at_ms,omitempty"`
	FinishedAtMs int64  `json:"finished_at_ms,omitempty"`
}

// AuthProtocolVersion is the visitor authentication protocol implemented by
// the privileged service. Version 2 pairs a controlled end by host_id + token
// (the server hashes the token scoped by host_id). Services installed by older
// builds report a lower value (or none at all) and would ignore host_id, so the
// GUI rejects them with an explicit "please reinstall the service" message
// instead of letting every visitor login fail with a cryptic server error.
const AuthProtocolVersion = 2

type Status struct {
	Running     bool     `json:"running"`
	Connected   bool     `json:"connected,omitempty"`
	TargetID    string   `json:"target_id,omitempty"`
	Mode        string   `json:"mode,omitempty"`
	Server      string   `json:"server,omitempty"`
	RouteCount  int      `json:"route_count,omitempty"`
	LocalAddrs  []string `json:"local_addrs,omitempty"`
	TUN         string   `json:"tun,omitempty"`
	Version     string   `json:"version,omitempty"`
	AuthVersion int      `json:"auth_version,omitempty"`
}

type Response struct {
	OK       bool                `json:"ok"`
	Message  string              `json:"message,omitempty"`
	Status   *Status             `json:"status,omitempty"`
	Routes   []protocol.Route    `json:"routes,omitempty"`
	Logs     []string            `json:"logs,omitempty"`
	LogSeq   uint64              `json:"log_seq,omitempty"`
	Transfer *FileTransferStatus `json:"transfer,omitempty"`
}

// Client is a single named-pipe IPC connection.
type Client struct {
	conn pipeConn
}

func (c *Client) Close() error { return c.conn.Close() }

func (c *Client) Call(req Request) (Response, error) {
	var resp Response
	if err := c.conn.writeJSON(req); err != nil {
		return resp, err
	}
	if err := c.conn.readJSON(&resp); err != nil {
		return resp, err
	}
	return resp, nil
}
