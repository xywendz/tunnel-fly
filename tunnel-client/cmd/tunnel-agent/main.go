// Command tunnel-agent is the Linux/麒麟/Windows controlled-end daemon (zero privileges).
package main

import (
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"tunnel-client/internal/agent"
)

func main() {
	configPath := flag.String("config", "/etc/tunnel-fly/agent.yaml", "path to agent.yaml")
	flag.Parse()
	cfg, err := agent.LoadConfig(*configPath)
	if err != nil {
		slog.Error("load config failed", "err", err)
		os.Exit(1)
	}
	a, err := agent.New(cfg)
	if err != nil {
		slog.Error("init agent failed", "err", err)
		os.Exit(1)
	}
	a.Start()
	slog.Info("tunnel agent starting (connection established asynchronously; check logs for login/connect errors)",
		"server", cfg.Server.Address, "client", cfg.Client.Name, "host_id", a.HostID())
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
	a.Stop()
	slog.Info("tunnel agent stopped")
}
