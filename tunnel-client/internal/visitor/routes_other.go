//go:build !linux && !windows

package visitor

import "fmt"

func configureTUNInterface(name, virtualIP string, mtu int) error {
	return fmt.Errorf("TUN interface configuration is not supported on this OS")
}

func installRoute(cidr, tunName string) error {
	return fmt.Errorf("split route installation is not supported on this OS")
}

func removeRoute(cidr, tunName string) error {
	return fmt.Errorf("split route removal is not supported on this OS")
}

func routeConflicts(cidr, tunName string) (bool, error) {
	return false, nil
}
