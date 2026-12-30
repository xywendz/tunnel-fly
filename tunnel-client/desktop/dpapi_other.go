//go:build !windows

package main

import "fmt"

func dpapiProtect(plain string) (string, error) {
	return "", fmt.Errorf("DPAPI is Windows-only")
}

func dpapiUnprotect(_ string) (string, error) {
	return "", fmt.Errorf("DPAPI is Windows-only")
}
