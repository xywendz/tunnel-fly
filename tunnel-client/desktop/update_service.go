package main

import (
	"errors"
	"fmt"

	"github.com/wailsapp/wails/v3/pkg/application"

	"tunnel-client/desktop/internal/selfupdate"
)

// UpdateService exposes the desktop app's version and manual update check to
// the frontend via Wails bindings.
type UpdateService struct {
	app     *application.App
	ready   bool
	initErr error
}

// Version returns the version injected at build time (git describe --tags).
func (s *UpdateService) Version() string {
	return selfupdate.Version
}

// Repository returns the GitHub releases page for the project.
func (s *UpdateService) Repository() string {
	return selfupdate.Repository
}

// Check triggers a user-visible GitHub release check and opens the Wails
// built-in updater window. It returns immediately; download/verify/restart are
// driven by the updater window in the background.
func (s *UpdateService) Check() error {
	if s == nil || s.app == nil || !s.ready || s.app.Updater == nil {
		if s != nil && s.initErr != nil {
			return fmt.Errorf("自动更新不可用：%w", s.initErr)
		}
		return errors.New("自动更新不可用：当前构建未启用")
	}
	go func() {
		if err := selfupdate.CheckNow(s.app.Context(), s.app.Updater); err != nil {
			s.app.Event.Emit("log", "检查更新失败: "+err.Error())
		}
	}()
	return nil
}
