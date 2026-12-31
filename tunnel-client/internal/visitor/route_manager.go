package visitor

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"tunnel-client/internal/protocol"
)

type routeState struct {
	TunName string   `json:"tun_name"`
	CIDRs   []string `json:"cidrs"`
}

// routeManager installs only the effective split routes to the TUN adapter and
// persists them so a crashed service can clean up on next start.
type routeManager struct {
	mu      sync.Mutex
	tunName string
	state   routeState
	logger  *slog.Logger
}

func newRouteManager(tunName string, logger *slog.Logger) *routeManager {
	return &routeManager{
		tunName: tunName,
		state:   routeState{TunName: tunName},
		logger:  logger,
	}
}

func stateFilePath() (string, error) {
	if dir := os.Getenv("TUNNEL_STATE_DIR"); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		return filepath.Join(dir, "routes.json"), nil
	}
	for _, dir := range []string{`C:\ProgramData\TunnelFly`, "/var/lib/tunnel-fly"} {
		if _, err := os.Stat(dir); err == nil {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return "", err
			}
			return filepath.Join(dir, "routes.json"), nil
		}
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(cache, "tunnel-fly")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(dir, "routes.json"), nil
}

func (rm *routeManager) saveLocked() error {
	p, err := stateFilePath()
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(rm.state, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o600)
}

// Apply synchronizes the installed OS routes with the effective route set.
func (rm *routeManager) Apply(routes []protocol.Route) error {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	desired := make(map[string]bool)
	for _, r := range routes {
		if !r.Enabled {
			continue
		}
		prefix, err := netip.ParsePrefix(r.CIDR)
		if err != nil {
			continue
		}
		// Never route the default network or overly broad prefixes.
		if prefix.Bits() < 8 {
			rm.logger.Warn("ignore unsafe route CIDR", "cidr", r.CIDR)
			continue
		}
		cidr := prefix.Masked().String()
		if conflict, err := routeConflicts(cidr, rm.tunName); err == nil && conflict {
			rm.logger.Warn("skip route conflicting with local network", "cidr", cidr, "policy", "reject")
			continue
		}
		desired[cidr] = true
	}
	current := make(map[string]bool, len(rm.state.CIDRs))
	for _, c := range rm.state.CIDRs {
		current[c] = true
	}
	var removed, added []string
	for c := range current {
		if !desired[c] {
			if err := removeRoute(c, rm.tunName); err != nil {
				rm.logger.Warn("remove route failed", "cidr", c, "err", err)
			}
			removed = append(removed, c)
		}
	}
	for c := range desired {
		if !current[c] {
			if err := installRoute(c, rm.tunName); err != nil {
				return fmt.Errorf("install split route %s: %w", c, err)
			}
			added = append(added, c)
		}
	}
	_ = removed
	next := make([]string, 0, len(desired))
	for c := range desired {
		next = append(next, c)
	}
	sort.Strings(next)
	rm.state.CIDRs = next
	return rm.saveLocked()
}

// Clear removes all routes tracked by this manager.
func (rm *routeManager) Clear() error {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	for _, c := range rm.state.CIDRs {
		if err := removeRoute(c, rm.tunName); err != nil {
			rm.logger.Warn("remove route failed", "cidr", c, "err", err)
		}
	}
	rm.state.CIDRs = nil
	p, err := stateFilePath()
	if err == nil {
		_ = os.Remove(p)
	}
	return nil
}

// CleanupRoutesFromFile removes stale split routes recorded by a previous run.
func CleanupRoutesFromFile() error {
	p, err := stateFilePath()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var st routeState
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	var firstErr error
	for _, c := range st.CIDRs {
		if err := removeRoute(c, st.TunName); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) && firstErr == nil {
		firstErr = err
	}
	return firstErr
}
