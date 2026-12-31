//go:build windows

package visitor

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
)

func runNetsh(args ...string) error {
	out, err := exec.Command("netsh", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func configureTUNInterface(name, virtualIP string, mtu int) error {
	prefix, err := netip.ParsePrefix(virtualIP)
	if err != nil {
		return fmt.Errorf("invalid virtual_ip %q: %w", virtualIP, err)
	}
	if !prefix.Addr().Is4() {
		return fmt.Errorf("virtual_ip must be IPv4 on Windows: %q", virtualIP)
	}
	ip := prefix.Addr()
	mask := net.CIDRMask(prefix.Bits(), 32)
	maskStr := net.IP(mask).String()
	if err := runNetsh("interface", "ipv4", "set", "address", "name="+name, "static", ip.String(), maskStr); err != nil {
		return err
	}
	if err := runNetsh("interface", "ipv4", "set", "interface", name, "mtu="+fmt.Sprint(mtu)); err != nil {
		return err
	}
	return nil
}

func installRoute(cidr, tunName string) error {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return err
	}
	if !prefix.Addr().Is4() {
		return nil // IPv6 routes are not installed by netsh ipv4
	}
	return runNetsh("interface", "ipv4", "add", "route", prefix.Masked().String(), "interface="+tunName)
}

func removeRoute(cidr, tunName string) error {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return err
	}
	if !prefix.Addr().Is4() {
		return nil
	}
	out, err := exec.Command("netsh", "interface", "ipv4", "delete", "route", prefix.Masked().String(), "interface="+tunName).CombinedOutput()
	if err != nil && !strings.Contains(strings.ToLower(string(out)), "not found") {
		return fmt.Errorf("netsh delete route: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func routeConflicts(cidr, tunName string) (bool, error) {
	want, err := netip.ParsePrefix(cidr)
	if err != nil || !want.Addr().Is4() {
		return false, err
	}
	out, err := exec.Command("route", "print", "-4").Output()
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		ip := net.ParseIP(fields[0])
		mask := net.ParseIP(fields[1])
		if ip == nil || mask == nil {
			continue
		}
		bits, _ := net.IPMask(mask.To4()).Size()
		if bits == 0 || bits >= 32 {
			continue
		}
		p, ok := netip.AddrFromSlice(ip.To4())
		if !ok {
			continue
		}
		existing := netip.PrefixFrom(p.Unmap(), bits).Masked()
		if existing.Overlaps(want) {
			return true, nil
		}
	}
	return false, nil
}
