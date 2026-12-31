//go:build !windows

package main

import "errors"

// InstallService is only available on Windows.
func (s *VisitorService) InstallService() error {
	return errors.New("特权服务安装仅支持 Windows")
}

// StopService is only available on Windows.
func (s *VisitorService) StopService() error {
	return errors.New("停止特权服务仅支持 Windows")
}
