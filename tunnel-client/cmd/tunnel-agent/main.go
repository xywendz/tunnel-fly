// Command tunnel-agent is the Linux/麒麟/Windows controlled-end daemon (zero privileges).
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"tunnel-client/internal/agent"
	"tunnel-client/internal/logging"
)

func usage() {
	out := flag.CommandLine.Output()
	fmt.Fprintf(out, "Usage:\n")
	fmt.Fprintf(out, "  tunnel-agent [-config agent.yaml]\n")
	fmt.Fprintf(out, "  tunnel-agent sample-config [-o agent.yaml] [-force]\n\n")
	fmt.Fprintf(out, "Commands:\n")
	fmt.Fprintf(out, "  sample-config   输出配置文件样例（默认到标准输出，-o 写入指定文件）\n\n")
	fmt.Fprintf(out, "Flags:\n")
	flag.PrintDefaults()
}

func main() {
	configPath := flag.String("config", "/etc/tunnel-fly/agent.yaml", "path to agent.yaml")
	flag.Usage = usage
	flag.Parse()

	if args := flag.Args(); len(args) > 0 {
		switch args[0] {
		case "sample-config":
			os.Exit(runSampleConfig(args[1:]))
		default:
			fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
			usage()
			os.Exit(2)
		}
	}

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

// runSampleConfig prints the sample agent.yaml to stdout, or writes it to -o.
func runSampleConfig(args []string) int {
	fs := flag.NewFlagSet("sample-config", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	outPath := fs.String("o", "", "write sample config to file instead of stdout")
	force := fs.Bool("force", false, "overwrite existing file specified by -o")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	sample := agent.SampleConfig()
	if *outPath == "" {
		fmt.Print(sample)
		return 0
	}
	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			fmt.Fprintf(os.Stderr, "refusing to overwrite existing file %s (use -force to overwrite)\n", *outPath)
			return 1
		}
	}
	if dir := filepath.Dir(*outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "create directory %s: %v\n", dir, err)
			return 1
		}
	}
	if err := os.WriteFile(*outPath, []byte(sample), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", *outPath, err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "sample config written to %s\n", *outPath)
	return 0
}
