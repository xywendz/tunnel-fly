// Command agentpkg builds install packages for the controlled-end agent
// (cmd/tunnel-agent) from an already compiled binary.
//
// Per target OS the following packages are produced:
//
//	linux/<arch>    .deb (Debian / Ubuntu / UOS / Kylin desktop),
//	                .rpm (RHEL / CentOS / openEuler / Anolis / Kylin server),
//	                .tar.gz (generic systemd install package)
//	windows/<arch>  .zip (binary + config sample + README)
//	darwin/<arch>   .tar.gz (binary + config sample + README)
//
// Linux packages contain the binary, /etc/tunnel-fly/agent.yaml,
// /etc/tunnel-fly/agent.env, the tunnel-agent.service systemd unit and
// maintainer scripts that create the tunnel-fly user/directories, reload
// systemd and enable/restart the service once a pairing token is configured.
//
// Run from tunnel-client/build/agentpkg (the build scripts do this for you):
//
//	go run . -bin ../../dist/tunnel-agent-linux-amd64 -os linux -arch amd64 -version v1.2.3 -out ../../dist/packages
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type cliOptions struct {
	binPath string
	osName  string
	arch    string
	version string
	outDir  string
	formats string
	name    string
	epoch   int64
}

func main() {
	var o cliOptions
	flag.StringVar(&o.binPath, "bin", "", "path to the compiled tunnel-agent binary (required)")
	flag.StringVar(&o.osName, "os", "", "target GOOS: linux, windows or darwin (required)")
	flag.StringVar(&o.arch, "arch", "", "target GOARCH: amd64, arm64, loong64 or 386 (required)")
	flag.StringVar(&o.version, "version", "dev", "agent version (e.g. v1.2.3 or git describe output)")
	flag.StringVar(&o.outDir, "out", "dist/packages", "output directory for install packages")
	flag.StringVar(&o.formats, "formats", "", "comma-separated formats to build; default depends on -os (linux: deb,rpm,tar.gz; windows: zip; darwin: tar.gz)")
	flag.StringVar(&o.name, "name", "tunnel-agent", "package / service base name")
	flag.Int64Var(&o.epoch, "timestamp", 0, "unix mtime for reproducible builds (default: SOURCE_DATE_EPOCH or current time)")
	flag.Parse()

	if err := run(o); err != nil {
		fmt.Fprintf(os.Stderr, "agentpkg: %v\n", err)
		os.Exit(1)
	}
}

func defaultFormats(osName string) []string {
	switch osName {
	case "linux":
		return []string{"deb", "rpm", "tar.gz"}
	case "windows":
		return []string{"zip"}
	case "darwin":
		return []string{"tar.gz"}
	}
	return nil
}

func parseFormats(raw, osName string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		f := defaultFormats(osName)
		if f == nil {
			return nil, fmt.Errorf("unsupported -os %q (expected linux, windows or darwin)", osName)
		}
		return f, nil
	}
	seen := map[string]bool{}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		if p == "" || seen[p] {
			continue
		}
		switch p {
		case "deb", "rpm":
			if osName != "linux" {
				return nil, fmt.Errorf("format %q is only supported for -os linux", p)
			}
		case "zip":
			if osName != "windows" {
				return nil, fmt.Errorf("format %q is only supported for -os windows", p)
			}
		case "tar.gz":
		default:
			return nil, fmt.Errorf("unknown format %q (supported: deb, rpm, tar.gz, zip)", p)
		}
		seen[p] = true
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no package formats selected")
	}
	return out, nil
}

func resolveMTime(flagEpoch int64) time.Time {
	sec := flagEpoch
	if sec == 0 {
		if env := strings.TrimSpace(os.Getenv("SOURCE_DATE_EPOCH")); env != "" {
			if v, err := strconv.ParseInt(env, 10, 64); err == nil {
				sec = v
			}
		}
	}
	if sec == 0 {
		sec = time.Now().Unix()
	}
	return time.Unix(sec, 0).UTC()
}

func run(o cliOptions) error {
	if o.binPath == "" {
		return fmt.Errorf("-bin is required")
	}
	if o.osName == "" {
		return fmt.Errorf("-os is required")
	}
	if o.arch == "" {
		return fmt.Errorf("-arch is required")
	}
	formats, err := parseFormats(o.formats, o.osName)
	if err != nil {
		return err
	}
	binary, err := os.ReadFile(o.binPath)
	if err != nil {
		return fmt.Errorf("read binary: %w", err)
	}
	if len(binary) == 0 {
		return fmt.Errorf("binary %s is empty", o.binPath)
	}
	if err := os.MkdirAll(o.outDir, 0o755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}

	mtime := resolveMTime(o.epoch)
	pv := parseVersion(o.version)
	name := o.name

	for _, format := range formats {
		var (
			data []byte
			file string
		)
		switch format {
		case "deb":
			arch, err := debArch(o.arch)
			if err != nil {
				return err
			}
			data, err = buildDeb(debOptions{
				Name:        name,
				Version:     pv.Deb,
				Arch:        arch,
				Maintainer:  "TunnelFly <noreply@tunnel-fly.local>",
				Description: "TunnelFly controlled-end agent (WSS reverse tunnel)",
				LongDesc: "TunnelFly 被控端 Agent：主动外连服务端建立 WSS + yamux 反向隧道，\n" +
					"零特权运行（无需 root、TUN 或入站端口），支持可访问网段声明、\n" +
					"单服务公网端口映射与文件接收。",
				MTime: mtime,
			}, linuxFiles(binary, mtime), defaultDebScripts())
			if err != nil {
				return fmt.Errorf("build deb: %w", err)
			}
			file = fmt.Sprintf("%s_%s_%s.deb", name, pv.Deb, arch)
		case "rpm":
			arch, err := rpmArch(o.arch)
			if err != nil {
				return err
			}
			data, err = buildRPM(rpmOptions{
				Name:        name,
				Version:     pv.RPM,
				Release:     pv.RPMRel,
				Arch:        arch,
				Summary:     "TunnelFly controlled-end agent (WSS reverse tunnel)",
				Description: "TunnelFly 被控端 Agent：主动外连服务端建立 WSS + yamux 反向隧道，零特权运行（无需 root、TUN 或入站端口），支持可访问网段声明、单服务公网端口映射与文件接收。",
				License:     "Proprietary",
				MTime:       mtime,
			}, linuxFiles(binary, mtime), defaultRPMScripts())
			if err != nil {
				return fmt.Errorf("build rpm: %w", err)
			}
			file = fmt.Sprintf("%s-%s-%s.%s.rpm", name, pv.RPM, pv.RPMRel, arch)
		case "tar.gz":
			switch o.osName {
			case "linux":
				data, err = buildLinuxTarGz(name, o.arch, pv.File, binary, mtime)
				file = fmt.Sprintf("%s-%s-linux-%s.tar.gz", name, pv.File, o.arch)
			case "darwin":
				data, err = buildDarwinTarGz(name, o.arch, pv.File, binary, mtime)
				file = fmt.Sprintf("%s-%s-darwin-%s.tar.gz", name, pv.File, o.arch)
			default:
				return fmt.Errorf("format \"tar.gz\" is not supported for -os %q", o.osName)
			}
			if err != nil {
				return fmt.Errorf("build tar.gz: %w", err)
			}
		case "zip":
			if o.osName != "windows" {
				return fmt.Errorf("format \"zip\" is only supported for -os windows")
			}
			data, err = buildWindowsZip(name, o.arch, pv.File, binary, mtime)
			if err != nil {
				return fmt.Errorf("build zip: %w", err)
			}
			file = fmt.Sprintf("%s-%s-windows-%s.zip", name, pv.File, o.arch)
		}
		outPath := filepath.Join(o.outDir, file)
		if err := os.WriteFile(outPath, data, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", outPath, err)
		}
		fmt.Printf("packaged %s\n", outPath)
	}
	return nil
}

func debArch(goarch string) (string, error) {
	switch goarch {
	case "amd64":
		return "amd64", nil
	case "arm64":
		return "arm64", nil
	case "loong64":
		return "loong64", nil
	case "386":
		return "i386", nil
	}
	return "", fmt.Errorf("unsupported linux arch %q for deb (supported: amd64, arm64, loong64, 386)", goarch)
}

func rpmArch(goarch string) (string, error) {
	switch goarch {
	case "amd64":
		return "x86_64", nil
	case "arm64":
		return "aarch64", nil
	case "loong64":
		return "loongarch64", nil
	case "386":
		return "i686", nil
	}
	return "", fmt.Errorf("unsupported linux arch %q for rpm (supported: amd64, arm64, loong64, 386)", goarch)
}
