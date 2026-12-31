package main

import (
	"encoding/json"
	"os"
	"path/filepath"

	"tunnel-client/internal/ipc"
	"tunnel-client/internal/protocol"
)

type storedEnd struct {
	ControlledEnd
	// Shadow the embedded plaintext Token so it is never written to disk.
	Token    string `json:"token,omitempty"`
	TokenEnc string `json:"token_enc,omitempty"`
}

type storedVisitorTarget struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	HostID   string `json:"host_id,omitempty"`
	TokenEnc string `json:"token_enc,omitempty"`
}

type storedConfig struct {
	SystemConfig
	PasswordEnc     string                `json:"password_enc,omitempty"`
	End             *storedEnd            `json:"end,omitempty"`
	Visitor         VisitorConfig         `json:"visitor"`
	VisitorTargets  []storedVisitorTarget `json:"visitor_targets"`
	VisitorSelected string                `json:"visitor_selected"`

	// Legacy fields, migrated once on load.
	LegacyEnds            []storedEnd         `json:"ends,omitempty"`
	LegacyClientName      string              `json:"client_name,omitempty"`
	LegacyTokenEnc        string              `json:"token_enc,omitempty"`
	LegacyVisitorTokenEnc string              `json:"visitor_token_enc,omitempty"`
	LegacyServices        []protocol.Service  `json:"agent_services,omitempty"`
	LegacyRoutes          []protocol.Route    `json:"agent_routes,omitempty"`
	LegacyMode            string              `json:"mode,omitempty"`
	LegacyTunName         string              `json:"tun_name,omitempty"`
	LegacyVirtualIP       string              `json:"virtual_ip,omitempty"`
	LegacyMTU             int                 `json:"mtu,omitempty"`
	LegacyConflict        string              `json:"conflict_policy,omitempty"`
	LegacyFailClosed      bool                `json:"fail_closed,omitempty"`
	LegacyListeners       []ipc.LocalListener `json:"local_listeners,omitempty"`
	LegacyMaxStreams      int                 `json:"max_streams,omitempty"`
	LegacyNewStreams      int                 `json:"new_streams_per_sec,omitempty"`
}

func configPath() (string, error) {
	base := os.Getenv("APPDATA")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, "AppData", "Roaming")
	}
	dir := filepath.Join(base, "TunnelFly")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.json"), nil
}

// configFileExists reports whether a persisted config.json exists. It is used
// by SystemService.Load to report whether the client has been configured.
func configFileExists() bool {
	p, err := configPath()
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// LoadConfig reads the persisted system config, the single controlled end and
// visitor settings, decrypting DPAPI-protected credentials. Older multi-end or
// single-profile configs are migrated to the single-end layout on first load.
func LoadConfig() (SystemConfig, string, ControlledEnd, VisitorConfig, VisitorTargets, error) {
	sys := defaultSystemConfig()
	vis := defaultVisitorConfig()
	var end ControlledEnd
	var targets VisitorTargets
	var password string

	p, err := configPath()
	if err != nil {
		return sys, password, end, vis, targets, err
	}
	b, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return sys, password, end, vis, targets, nil
	}
	if err != nil {
		return sys, password, end, vis, targets, err
	}
	var sc storedConfig
	if err := json.Unmarshal(b, &sc); err != nil {
		return sys, password, end, vis, targets, err
	}
	sys = sc.SystemConfig
	if sys.ServerAddress == "" {
		sys.ServerAddress = defaultSystemConfig().ServerAddress
	}
	// Credentials are always kept locally (DPAPI-encrypted on disk) so the GUI
	// can restore the login form and re-authenticate without user interaction.
	password, _ = dpapiUnprotect(sc.PasswordEnc)
	sys.Password = password
	sys.Remember = true
	vis = sc.Visitor
	legacyVisitor := vis.Mode == ""
	if legacyVisitor {
		vis = defaultVisitorConfig()
	}

	se := sc.End
	if se == nil && len(sc.LegacyEnds) > 0 {
		se = &sc.LegacyEnds[0]
	}
	if se != nil {
		tok, _ := dpapiUnprotect(se.TokenEnc)
		end = ControlledEnd{Name: se.Name, HostID: se.HostID, Token: tok, Routes: se.Routes}
	} else if sc.LegacyTokenEnc != "" || sc.LegacyClientName != "" || len(sc.LegacyRoutes) > 0 {
		tok, _ := dpapiUnprotect(sc.LegacyTokenEnc)
		end = ControlledEnd{Name: sc.LegacyClientName, Token: tok, Routes: sc.LegacyRoutes}
	}

	for _, st := range sc.VisitorTargets {
		tok, _ := dpapiUnprotect(st.TokenEnc)
		targets.Targets = append(targets.Targets, VisitorTarget{ID: st.ID, Name: st.Name, HostID: st.HostID, Token: tok})
	}
	targets.Selected = sc.VisitorSelected
	if len(targets.Targets) > 0 {
		found := false
		for _, t := range targets.Targets {
			if t.ID == targets.Selected {
				found = true
				break
			}
		}
		if !found {
			targets.Selected = targets.Targets[0].ID
		}
	} else if sc.LegacyVisitorTokenEnc != "" {
		tok, _ := dpapiUnprotect(sc.LegacyVisitorTokenEnc)
		if tok != "" {
			targets.Targets = []VisitorTarget{{ID: "default", Name: "默认被控端", Token: tok}}
			targets.Selected = "default"
		}
	}

	if legacyVisitor && sc.LegacyMode != "" {
		vis.Mode = sc.LegacyMode
		vis.TunName = sc.LegacyTunName
		vis.VirtualIP = sc.LegacyVirtualIP
		vis.MTU = sc.LegacyMTU
		vis.ConflictPolicy = sc.LegacyConflict
		vis.FailClosed = sc.LegacyFailClosed
		vis.MaxStreams = sc.LegacyMaxStreams
		vis.NewStreamsPerSec = sc.LegacyNewStreams
		vis.LocalListeners = sc.LegacyListeners
	}
	// Older builds defaulted to 256 streams / 50 new streams per second, which a
	// browser loading one page can exhaust (SYN bursts trigger RST + retries).
	// Upgrade configs that still carry those untouched defaults.
	if vis.MaxStreams == 256 && vis.NewStreamsPerSec == 50 {
		vis.MaxStreams = 1024
		vis.NewStreamsPerSec = 200
	}
	return sys, password, end, vis, targets, nil
}

// SaveConfig persists system config, the single controlled end, visitor
// settings and DPAPI-protected credentials. Passwords/tokens are never written
// in plaintext.
func SaveConfig(sys SystemConfig, password string, end ControlledEnd, vis VisitorConfig, targets VisitorTargets) error {
	p, err := configPath()
	if err != nil {
		return err
	}
	// Never serialize the decrypted Password field into config.json.
	sys.Password = ""
	sys.Remember = true
	sc := storedConfig{
		SystemConfig:    sys,
		Visitor:         vis,
		VisitorSelected: targets.Selected,
	}
	if password != "" {
		sc.PasswordEnc, err = dpapiProtect(password)
		if err != nil {
			return err
		}
	}
	tokEnc, err := dpapiProtect(end.Token)
	if err != nil {
		return err
	}
	sc.End = &storedEnd{
		ControlledEnd: ControlledEnd{Name: end.Name, HostID: end.HostID, Routes: end.Routes},
		TokenEnc:      tokEnc,
	}
	for _, t := range targets.Targets {
		enc, err := dpapiProtect(t.Token)
		if err != nil {
			return err
		}
		sc.VisitorTargets = append(sc.VisitorTargets, storedVisitorTarget{ID: t.ID, Name: t.Name, HostID: t.HostID, TokenEnc: enc})
	}
	b, err := json.MarshalIndent(sc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o600)
}
