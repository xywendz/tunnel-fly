//go:build linux

package visitor

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

func runIP(args ...string) error {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func configureTUNInterface(name, virtualIP string, mtu int) error {
	addr, err := netip.ParsePrefix(virtualIP)
	if err != nil {
		return fmt.Errorf("invalid virtual_ip %q: %w", virtualIP, err)
	}
	// Ignore "File exists" when the address is already assigned.
	if out, err := exec.Command("ip", "addr", "add", addr.String(), "dev", name).CombinedOutput(); err != nil {
		if !strings.Contains(string(out), "File exists") {
			return fmt.Errorf("ip addr add: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}
	if err := runIP("link", "set", "dev", name, "up", "mtu", fmt.Sprint(mtu)); err != nil {
		return err
	}
	return nil
}

func installRoute(cidr, tunName string) error {
	return runIP("route", "replace", cidr, "dev", tunName)
}

func removeRoute(cidr, tunName string) error {
	return runIP("route", "del", cidr, "dev", tunName)
}

func routeConflicts(cidr, tunName string) (bool, error) {
	want, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false, err
	}
	out, err := exec.Command("ip", "-4", "route", "show").Output()
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if strings.Contains(line, "dev "+tunName) {
			continue
		}
		p, err := netip.ParsePrefix(fields[0])
		if err != nil || p.Bits() == 0 {
			continue
		}
		if p.Overlaps(want) {
			return true, nil
		}
	}
	return false, nil
}
