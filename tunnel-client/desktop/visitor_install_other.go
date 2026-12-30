//go:build !windows

package main

import "errors"

// InstallService is only available on Windows.
func (s *VisitorService) InstallService() error {
	return errors.New("特权服务安装仅支持 Windows")
}
