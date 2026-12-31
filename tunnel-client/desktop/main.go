package main

import (
	"embed"
	"errors"
	"log"
	"runtime"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
	"github.com/wailsapp/wails/v3/pkg/updater"

	"tunnel-client/desktop/internal/selfupdate"
)

//go:embed all:frontend/dist
var assets embed.FS

func init() {
	application.RegisterEvent[string]("log")
	application.RegisterEvent[SystemStatus]("system-status")
}

func main() {
	// Helper mode for the built-in updater: it re-launches this same executable
	// with sentinel env vars to swap the binary and restart. Must run before
	// application.New so the helper never creates a GUI window.
	updater.HandleHelperMode()

	sysSvc := &SystemService{}
	agentSvc := &AgentService{}
	visitorSvc := &VisitorService{}
	fileSvc := &FileTransferService{}
	updateSvc := &UpdateService{}

	app := application.New(application.Options{
		Name:        "TunnelFly",
		Description: "Windows desktop client for TunnelFly (Agent & Visitor)",
		Services: []application.Service{
			application.NewService(sysSvc),
			application.NewService(agentSvc),
			application.NewService(visitorSvc),
			application.NewService(fileSvc),
			application.NewService(updateSvc),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
		Windows: application.WindowsOptions{
			DisableQuitOnLastWindowClosed: true,
		},
	})
	sysSvc.setApp(app)
	agentSvc.setApp(app)
	agentSvc.setSystem(sysSvc)
	visitorSvc.setApp(app)
	visitorSvc.setSystem(sysSvc)
	fileSvc.setApp(app)
	fileSvc.setVisitor(visitorSvc)
	sysSvc.onServerChanged = agentSvc.Restart
	sysSvc.Load()
	agentSvc.AutoStart()

	// GitHub Releases auto-update: check once shortly after startup, then every
	// 6 hours. Manual checks from the UI / tray share the same updater instance.
	updateSvc.app = app
	if runtime.GOOS != "windows" {
		updateSvc.initErr = errors.New("当前平台暂不支持应用内自动更新")
	} else if err := selfupdate.Init(app.Updater, selfupdate.Version); err != nil {
		log.Printf("自动更新初始化失败: %v", err)
		updateSvc.initErr = err
	} else {
		updateSvc.ready = true
		selfupdate.StartBackgroundChecks(app.Context(), app.Updater)
	}
	app.Event.On(selfupdate.CheckEvent, func(_ *application.CustomEvent) {
		checkUpdates(app, updateSvc)
	})

	win := app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            "TunnelFly 桌面客户端",
		Width:            1040,
		Height:           720,
		MinWidth:         860,
		MinHeight:        600,
		URL:              "/",
		BackgroundColour: application.NewRGB(244, 246, 250),
	})

	// Minimize to tray instead of exiting; the Agent keeps running in background.
	win.OnWindowEvent(events.Common.WindowClosing, func(e *application.WindowEvent) {
		win.Hide()
		e.Cancel()
	})

	tray := app.SystemTray.New()
	tray.SetTooltip("TunnelFly")
	tray.SetLabel("TunnelFly")
	tray.AttachWindow(win)
	tray.OnDoubleClick(func() { win.Show(); win.Focus() })
	menu := application.NewMenu()
	menu.Add("显示主窗口").OnClick(func(_ *application.Context) { win.Show(); win.Focus() })
	menu.AddSeparator()
	menu.Add("检查更新").OnClick(func(_ *application.Context) { checkUpdates(app, updateSvc) })
	menu.Add("退出 TunnelFly").OnClick(func(_ *application.Context) {
		agentSvc.Stop()
		app.Quit()
	})
	tray.SetMenu(menu)

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}

// checkUpdates triggers a manual update check. When updates are unavailable it
// shows a readable dialog because the GUI is built with -H windowsgui and has
// no console.
func checkUpdates(app *application.App, svc *UpdateService) {
	if err := svc.Check(); err != nil {
		app.Dialog.Error().SetTitle("检查更新").SetMessage(err.Error() + "\n\n可手动到 GitHub Releases 下载最新版本。").Show()
	}
}
