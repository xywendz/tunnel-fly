package main

import (
	_ "embed"
	"os"
	"time"
)

//go:embed templates/agent.yaml
var tmplAgentYAML string

//go:embed templates/agent.portable.yaml
var tmplPortableYAML string

//go:embed templates/agent.env
var tmplAgentEnv string

//go:embed templates/tunnel-agent.service
var tmplService string

//go:embed templates/install.sh
var tmplInstallSh string

//go:embed templates/README-linux.md
var tmplReadmeLinux string

//go:embed templates/README-windows.txt
var tmplReadmeWindows string

//go:embed templates/README-darwin.txt
var tmplReadmeDarwin string

// pkgFile describes one file (or directory) installed by a Linux package.
type pkgFile struct {
	Path    string      // absolute install path, e.g. /usr/local/bin/tunnel-agent
	Mode    os.FileMode // permission bits only (e.g. 0755)
	Owner   string
	Group   string
	Config  bool // configuration file (conffile in deb, %config in rpm)
	Dir     bool
	Content []byte
	MTime   time.Time
}

// linuxFiles returns the file set shipped by every Linux package
// (deb / rpm / generic tar.gz): binary, config files and the systemd unit.
func linuxFiles(binary []byte, mtime time.Time) []pkgFile {
	return []pkgFile{
		{Path: "/etc/tunnel-fly", Mode: 0o750, Owner: "root", Group: "tunnel-fly", Dir: true, MTime: mtime},
		{Path: "/etc/tunnel-fly/agent.yaml", Mode: 0o640, Owner: "root", Group: "tunnel-fly", Config: true, Content: []byte(tmplAgentYAML), MTime: mtime},
		{Path: "/etc/tunnel-fly/agent.env", Mode: 0o600, Owner: "root", Group: "root", Config: true, Content: []byte(tmplAgentEnv), MTime: mtime},
		{Path: "/usr/lib/systemd/system/tunnel-agent.service", Mode: 0o644, Owner: "root", Group: "root", Content: []byte(tmplService), MTime: mtime},
		{Path: "/usr/local/bin/tunnel-agent", Mode: 0o755, Owner: "root", Group: "root", Content: binary, MTime: mtime},
	}
}
