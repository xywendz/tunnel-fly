package main

import (
	"embed"
	"errors"
	"log"
	"runtime"
	"time"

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

	var win *application.WebviewWindow
	app := application.New(application.Options{
		Name:        "TunnelFly",
		Description: "Windows desktop client for TunnelFly (Agent & Visitor)",
		// Launching the exe again while a previous process is hidden in the
		// tray must bring that window back instead of starting a second
		// process (two WebViews on the same profile often fail to show).
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: "com.tunnelfly.desktop",
			OnSecondInstanceLaunch: func(_ application.SecondInstanceData) {
				showMainWindow(win)
			},
		},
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

	win = app.Window.NewWithOptions(application.WebviewWindowOptions{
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

	// Safety net: Wails normally shows the window after the first navigation
	// completes, which can silently never happen when WebView2 stalls on
	// startup (efficiency mode, locked user data dir). Force the window
	// visible shortly after the message loop starts so a running process
	// always has a reachable main window.
	go func() {
		time.Sleep(600 * time.Millisecond)
		showMainWindow(win)
	}()

	tray := app.SystemTray.New()
	tray.SetTooltip("TunnelFly")
	tray.SetLabel("TunnelFly")
	// Do NOT AttachWindow here: it turns a single click into a visibility
	// toggle (clicking the tray icon while the window is open hides it) and
	// repositions the main window like a tray popup. Clicking the tray icon
	// should always bring the main window back.
	showWindow := func() { showMainWindow(win) }
	tray.OnClick(showWindow)
	tray.OnDoubleClick(showWindow)
	menu := application.NewMenu()
	menu.Add("显示主窗口").OnClick(func(_ *application.Context) { showMainWindow(win) })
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

// showMainWindow brings the main window to the foreground, restoring it from
// hidden-in-tray or minimised state. Safe to call from any goroutine.
func showMainWindow(win *application.WebviewWindow) {
	if win == nil {
		return
	}
	win.Show()
	win.Focus()
}

// checkUpdates triggers a manual update check. When updates are unavailable it
// shows a readable dialog because the GUI is built with -H windowsgui and has
// no console.
func checkUpdates(app *application.App, svc *UpdateService) {
	if err := svc.Check(); err != nil {
		app.Dialog.Error().SetTitle("检查更新").SetMessage(err.Error() + "\n\n可手动到 GitHub Releases 下载最新版本。").Show()
	}
}
