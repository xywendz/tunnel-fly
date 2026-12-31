// Command tunnel-visitor is the Linux/麒麟 visitor daemon (host traffic proxy).
// Windows uses tunnel-visitor-svc (LocalSystem service) + Wails3 GUI.
package main

import (
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"tunnel-client/internal/logging"
	"tunnel-client/internal/visitor"
)

func main() {
	configPath := flag.String("config", "/etc/tunnel-fly/visitor.yaml", "path to visitor.yaml")
	flag.Parse()
	if len(flag.Args()) > 0 && flag.Args()[0] == "cleanup-routes" {
		if err := visitor.CleanupRoutesFromFile(); err != nil {
			slog.Warn("cleanup routes", "err", err)
		}
		return
	}
	cfg, err := visitor.LoadConfig(*configPath)
	if err != nil {
		slog.Error("load config failed", "err", err)
		os.Exit(1)
	}
	closer, logErr := logging.Setup(cfg.Logging.Level, cfg.Logging.File)
	if closer != nil {
		defer closer.Close()
	}
	if logErr != nil {
		slog.Warn("文件日志初始化失败，已回退为仅输出到 stderr", "level", cfg.Logging.Level, "file", cfg.Logging.File, "err", logErr)
	}
	e, err := visitor.New(cfg)
	if err != nil {
		slog.Error("init visitor failed", "err", err)
		os.Exit(1)
	}
	if err := e.Start(); err != nil {
		slog.Error("start visitor failed", "err", err)
		os.Exit(1)
	}
	slog.Info("visitor started", "server", cfg.Server.Address, "mode", cfg.Mode,
		"log_level", cfg.Logging.Level, "log_file", cfg.Logging.File)
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
	_ = e.Stop()
	slog.Info("visitor stopped")
}
