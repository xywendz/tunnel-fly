package protocol

import (
	"fmt"
	"strconv"
	"strings"
)

// ParsePorts parses a comma-separated port list and ranges (e.g. "22,80,443,8000-8080").
func ParsePorts(spec string) (map[int]bool, error) {
	result := make(map[int]bool)
	if strings.TrimSpace(spec) == "" {
		return result, nil
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			lo, err := strconv.Atoi(strings.TrimSpace(bounds[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			hi, err := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			if lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			for p := lo; p <= hi; p++ {
				result[p] = true
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q", part)
			}
			result[p] = true
		}
	}
	return result, nil
}

// PortAllowed evaluates all/allow/deny port policy.
func PortAllowed(policy, ports string, port int) bool {
	if policy == "all" {
		return true
	}
	set, err := ParsePorts(ports)
	if err != nil {
		return false
	}
	switch policy {
	case "allow":
		return set[port]
	case "deny":
		return !set[port]
	default:
		return false
	}
}
