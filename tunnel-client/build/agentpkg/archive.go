package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io/fs"
	"time"
)

// buildLinuxTarGz builds the generic Linux install package: a directory with
// the binary, agent.yaml, agent.env.example, the systemd unit, install.sh and
// a README. install.sh installs all files into the same paths as the deb/rpm
// packages (so switching between package types is seamless).
func buildLinuxTarGz(name, arch, version string, binary []byte, mtime time.Time) ([]byte, error) {
	mtime = mtime.Truncate(time.Second).UTC()
	root := fmt.Sprintf("%s-%s-linux-%s", name, version, arch)
	entries := []tarEntry{
		{Name: root + "/", Mode: 0o755, Dir: true, ModTime: mtime, Uname: "root", Gname: "root"},
		{Name: root + "/README.md", Mode: 0o644, Body: []byte(tmplReadmeLinux), ModTime: mtime, Uname: "root", Gname: "root"},
		{Name: root + "/agent.env.example", Mode: 0o600, Body: []byte(tmplAgentEnv), ModTime: mtime, Uname: "root", Gname: "root"},
		{Name: root + "/agent.yaml", Mode: 0o640, Body: []byte(tmplAgentYAML), ModTime: mtime, Uname: "root", Gname: "root"},
		{Name: root + "/install.sh", Mode: 0o755, Body: []byte(tmplInstallSh), ModTime: mtime, Uname: "root", Gname: "root"},
		{Name: root + "/tunnel-agent", Mode: 0o755, Body: binary, ModTime: mtime, Uname: "root", Gname: "root"},
		{Name: root + "/tunnel-agent.service", Mode: 0o644, Body: []byte(tmplService), ModTime: mtime, Uname: "root", Gname: "root"},
	}
	return writeTarGz(entries)
}

// buildDarwinTarGz builds the macOS command-line package (binary + portable
// config sample + README).
func buildDarwinTarGz(name, arch, version string, binary []byte, mtime time.Time) ([]byte, error) {
	mtime = mtime.Truncate(time.Second).UTC()
	root := fmt.Sprintf("%s-%s-darwin-%s", name, version, arch)
	entries := []tarEntry{
		{Name: root + "/", Mode: 0o755, Dir: true, ModTime: mtime, Uname: "root", Gname: "wheel"},
		{Name: root + "/README.txt", Mode: 0o644, Body: []byte(tmplReadmeDarwin), ModTime: mtime, Uname: "root", Gname: "wheel"},
		{Name: root + "/agent.yaml.example", Mode: 0o644, Body: []byte(tmplPortableYAML), ModTime: mtime, Uname: "root", Gname: "wheel"},
		{Name: root + "/tunnel-agent", Mode: 0o755, Body: binary, ModTime: mtime, Uname: "root", Gname: "wheel"},
	}
	return writeTarGz(entries)
}

type zipEntry struct {
	Name string
	Mode uint32
	Body []byte
}

func buildZip(entries []zipEntry, mtime time.Time) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{
			Name:     e.Name,
			Method:   zip.Deflate,
			Modified: mtime.Truncate(time.Second).UTC(),
		}
		hdr.SetMode(fs.FileMode(e.Mode))
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(e.Body); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// buildWindowsZip builds the Windows command-line package (binary + portable
// config sample + README).
func buildWindowsZip(name, arch, version string, binary []byte, mtime time.Time) ([]byte, error) {
	root := fmt.Sprintf("%s-%s-windows-%s", name, version, arch)
	entries := []zipEntry{
		{Name: root + "/README.txt", Mode: 0o644, Body: []byte(tmplReadmeWindows)},
		{Name: root + "/agent.yaml.example", Mode: 0o644, Body: []byte(tmplPortableYAML)},
		{Name: root + "/tunnel-agent.exe", Mode: 0o755, Body: binary},
	}
	return buildZip(entries, mtime)
}
