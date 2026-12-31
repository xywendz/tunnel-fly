// Command tunnel-agent is the Linux/麒麟/Windows controlled-end daemon (zero privileges).
package main

import (
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"tunnel-client/internal/agent"
	"tunnel-client/internal/logging"
)

func main() {
	configPath := flag.String("config", "/etc/tunnel-fly/agent.yaml", "path to agent.yaml")
	flag.Parse()
	cfg, err := agent.LoadConfig(*configPath)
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
	a, err := agent.New(cfg)
	if err != nil {
		slog.Error("init agent failed", "err", err)
		os.Exit(1)
	}
	a.Start()
	slog.Info("tunnel agent starting (connection established asynchronously; check logs for login/connect errors)",
		"server", cfg.Server.Address, "client", cfg.Client.Name, "host_id", a.HostID(),
		"log_level", cfg.Logging.Level, "log_file", cfg.Logging.File)
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
	a.Stop()
	slog.Info("tunnel agent stopped")
}
