package main

import (
	"embed"
	"errors"
	"io/fs"
	"log"
	"net/http"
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

// assetFS strips the embedded frontend/dist prefix so the SPA's index.html is
// served at the root of the asset server.
func assetFS() fs.FS {
	sub, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		log.Fatalf("嵌入前端资源异常: %v", err)
	}
	return sub
}

// noCacheAssets disables WebView caching for the embedded index.html and its
// hashed bundles. After an upgrade WebView2 could otherwise reuse a cached old
// index.html that references bundles removed by the new build, leaving the
// window blank even though the process started.
func noCacheAssets(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func main() {
	// Helper mode for the built-in updater: re-launches this executable with
	// sentinel env vars to swap the binary and restart. It must run before the
	// single-instance check (and before application.New) or the helper would be
	// mistaken for a duplicate launch or create a window.
	updater.HandleHelperMode()

	// Single-instance check before Wails touches the WebView2 profile, config
	// file or tray. A second launch must never create another WebView2
	// environment on the same user data folder: WebView2 fails controller
	// creation with "800700aa The requested resource is in use" and the new
	// process ends up with no window. The file lock is released by the kernel
	// when the process exits, so it can never go stale.
	lock, acquired, err := acquireInstanceLock()
	if err != nil {
		log.Printf("单实例校验失败: %v", err)
	} else if !acquired {
		showNativeMessage("TunnelFly 已在运行",
			"TunnelFly 已在后台运行。\n\n请在任务栏或系统托盘中切换到已打开的窗口；\n如需重启，请先从托盘菜单选择「退出 TunnelFly」。")
		return
	} else {
		defer lock.Release()
	}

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
			Handler:    application.BundledAssetFileServer(assetFS()),
			Middleware: noCacheAssets,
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

	win := app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:             "main",
		Title:            "TunnelFly 桌面客户端",
		Width:            1040,
		Height:           720,
		MinWidth:         860,
		MinHeight:        600,
		BackgroundColour: application.NewRGB(244, 246, 250),
	})

	// Minimize to tray instead of exiting; the Agent keeps running in the
	// background. RegisterHook runs synchronously before the default closing
	// listener, so Cancel() really prevents the native window from being
	// destroyed. Using OnWindowEvent here was asynchronous: the default close
	// listener won the race and destroyed the window, after which the tray icon
	// and relaunches could never show a window again.
	win.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		win.Hide()
		e.Cancel()
	})

	tray := app.SystemTray.New()
	tray.SetTooltip("TunnelFly")
	tray.SetLabel("TunnelFly")
	// Clicking the tray icon always brings the main window back (never toggles
	// it away), matching the menu's explicit show/hide entries.
	showWindow := func() { showMainWindow(win) }
	tray.OnClick(showWindow)
	tray.OnDoubleClick(showWindow)
	menu := app.Menu.New()
	menu.Add("显示窗口").OnClick(func(_ *application.Context) { showMainWindow(win) })
	menu.Add("隐藏窗口").OnClick(func(_ *application.Context) { win.Hide() })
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
	win.Show().Focus()
}

// checkUpdates triggers a manual update check. When updates are unavailable it
// shows a readable dialog because the GUI is built with -H windowsgui and has
// no console.
func checkUpdates(app *application.App, svc *UpdateService) {
	if err := svc.Check(); err != nil {
		app.Dialog.Error().SetTitle("检查更新").SetMessage(err.Error() + "\n\n可手动到 GitHub Releases 下载最新版本。").Show()
	}
}
