package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cavaliergopher/rpm"
)

func TestParseVersion(t *testing.T) {
	cases := []struct {
		raw  string
		want pkgVersion
	}{
		{"v1.2.3", pkgVersion{File: "1.2.3", Deb: "1.2.3", RPM: "1.2.3", RPMRel: "1"}},
		{"1.2.3", pkgVersion{File: "1.2.3", Deb: "1.2.3", RPM: "1.2.3", RPMRel: "1"}},
		{"v1.0.2-14-g801bce5", pkgVersion{File: "1.0.2.14.g801bce5", Deb: "1.0.2.14.g801bce5", RPM: "1.0.2", RPMRel: "14.g801bce5"}},
		{"801bce5", pkgVersion{File: "801bce5", Deb: "801bce5", RPM: "801bce5", RPMRel: "1"}},
		{"dev", pkgVersion{File: "0.0.0+dev", Deb: "0.0.0+dev", RPM: "0.0.0+dev", RPMRel: "1"}},
		{"", pkgVersion{File: "0.0.0", Deb: "0.0.0", RPM: "0.0.0", RPMRel: "1"}},
		{"v2.0.0-rc1", pkgVersion{File: "2.0.0.rc1", Deb: "2.0.0.rc1", RPM: "2.0.0", RPMRel: "rc1"}},
	}
	for _, c := range cases {
		if got := parseVersion(c.raw); got != c.want {
			t.Errorf("parseVersion(%q) = %+v, want %+v", c.raw, got, c.want)
		}
	}
}

type arMemberData struct {
	name string
	data []byte
}

func parseAr(t *testing.T, data []byte) []arMemberData {
	t.Helper()
	if !bytes.HasPrefix(data, []byte("!<arch>\n")) {
		t.Fatalf("missing ar magic")
	}
	rest := data[len("!<arch>\n"):]
	var out []arMemberData
	for len(rest) > 0 {
		if len(rest) < 60 {
			t.Fatalf("truncated ar header: %d bytes left", len(rest))
		}
		hdr := rest[:60]
		if string(hdr[58:60]) != "`\n" {
			t.Fatalf("bad ar header magic %q", hdr[58:60])
		}
		name := strings.TrimSpace(string(hdr[0:16]))
		var size int
		if _, err := fmt.Sscanf(strings.TrimSpace(string(hdr[48:58])), "%d", &size); err != nil {
			t.Fatalf("parse ar size: %v", err)
		}
		rest = rest[60:]
		if len(rest) < size {
			t.Fatalf("truncated ar member %s", name)
		}
		out = append(out, arMemberData{name: name, data: rest[:size]})
		rest = rest[size:]
		if size%2 == 1 {
			if len(rest) == 0 || rest[0] != '\n' {
				t.Fatalf("missing ar padding for %s", name)
			}
			rest = rest[1:]
		}
	}
	return out
}

type tarFile struct {
	mode int64
	dir  bool
	body []byte
}

func readTarGz(t *testing.T, data []byte) map[string]tarFile {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	out := map[string]tarFile{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar next: %v", err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("tar read %s: %v", hdr.Name, err)
		}
		out[hdr.Name] = tarFile{mode: hdr.Mode, dir: hdr.Typeflag == tar.TypeDir, body: body}
	}
	return out
}

func TestBuildDeb(t *testing.T) {
	mtime := time.Unix(1700000000, 0).UTC()
	binary := []byte("FAKE-AGENT-BINARY-PAYLOAD")
	files := linuxFiles(binary, mtime)
	data, err := buildDeb(debOptions{
		Name:        "tunnel-agent",
		Version:     "1.2.3",
		Arch:        "amd64",
		Maintainer:  "TunnelFly <noreply@tunnel-fly.local>",
		Description: "TunnelFly controlled-end agent",
		LongDesc:    "line one\nline two",
		MTime:       mtime,
	}, files, defaultDebScripts())
	if err != nil {
		t.Fatalf("buildDeb: %v", err)
	}

	members := parseAr(t, data)
	if len(members) != 3 {
		t.Fatalf("got %d ar members, want 3", len(members))
	}
	if members[0].name != "debian-binary" || string(members[0].data) != "2.0\n" {
		t.Fatalf("unexpected debian-binary member: %q %q", members[0].name, members[0].data)
	}
	if members[1].name != "control.tar.gz" || members[2].name != "data.tar.gz" {
		t.Fatalf("unexpected member order: %s, %s", members[1].name, members[2].name)
	}

	ctrl := readTarGz(t, members[1].data)
	for _, name := range []string{"./", "./conffiles", "./control", "./md5sums", "./postinst", "./prerm", "./postrm"} {
		if _, ok := ctrl[name]; !ok {
			t.Errorf("control.tar.gz missing %s", name)
		}
	}
	for _, name := range []string{"./postinst", "./prerm", "./postrm"} {
		if ctrl[name].mode&0o777 != 0o755 {
			t.Errorf("%s mode = %o, want 0755", name, ctrl[name].mode&0o777)
		}
	}

	control := string(ctrl["./control"].body)
	for _, want := range []string{
		"Package: tunnel-agent\n",
		"Version: 1.2.3\n",
		"Architecture: amd64\n",
		"Installed-Size: ",
		"Description: TunnelFly controlled-end agent\n line one\n line two\n",
	} {
		if !strings.Contains(control, want) {
			t.Errorf("control missing %q\n%s", want, control)
		}
	}

	conffiles := string(ctrl["./conffiles"].body)
	if conffiles != "/etc/tunnel-fly/agent.env\n/etc/tunnel-fly/agent.yaml\n" {
		t.Errorf("unexpected conffiles:\n%s", conffiles)
	}
	md5sums := string(ctrl["./md5sums"].body)
	binSum := md5.Sum(binary)
	wantLine := hex.EncodeToString(binSum[:]) + "  usr/local/bin/tunnel-agent"
	if !strings.Contains(md5sums, wantLine) {
		t.Errorf("md5sums missing %q:\n%s", wantLine, md5sums)
	}
	if strings.Contains(md5sums, "etc/tunnel-fly/agent.yaml") || strings.Contains(md5sums, "etc/tunnel-fly/agent.env") {
		t.Errorf("conffiles must not be listed in md5sums:\n%s", md5sums)
	}
	if !strings.Contains(string(ctrl["./postinst"].body), "systemctl daemon-reload") {
		t.Errorf("postinst does not manage systemd")
	}

	dataTar := readTarGz(t, members[2].data)
	checks := []struct {
		name string
		mode int64
		dir  bool
		body []byte
	}{
		{"./etc/tunnel-fly/", 0o750, true, nil},
		{"./etc/tunnel-fly/agent.yaml", 0o640, false, []byte(tmplAgentYAML)},
		{"./etc/tunnel-fly/agent.env", 0o600, false, []byte(tmplAgentEnv)},
		{"./usr/lib/systemd/system/tunnel-agent.service", 0o644, false, []byte(tmplService)},
		{"./usr/local/bin/tunnel-agent", 0o755, false, binary},
	}
	if len(dataTar) != len(checks) {
		t.Errorf("data.tar.gz has %d entries, want %d", len(dataTar), len(checks))
	}
	for _, c := range checks {
		got, ok := dataTar[c.name]
		if !ok {
			t.Errorf("data.tar.gz missing %s", c.name)
			continue
		}
		if got.mode&0o777 != c.mode {
			t.Errorf("%s mode = %o, want %o", c.name, got.mode&0o777, c.mode)
		}
		if got.dir != c.dir {
			t.Errorf("%s dir = %v, want %v", c.name, got.dir, c.dir)
		}
		if !bytes.Equal(got.body, c.body) {
			t.Errorf("%s content mismatch", c.name)
		}
	}
}

func TestBuildRPM(t *testing.T) {
	mtime := time.Unix(1700000000, 0).UTC()
	binary := []byte("FAKE-AGENT-BINARY-PAYLOAD")
	files := linuxFiles(binary, mtime)
	data, err := buildRPM(rpmOptions{
		Name:        "tunnel-agent",
		Version:     "1.2.3",
		Release:     "14.g801bce5",
		Arch:        "x86_64",
		Summary:     "TunnelFly controlled-end agent",
		Description: "TunnelFly agent package",
		License:     "Proprietary",
		MTime:       mtime,
	}, files, defaultRPMScripts())
	if err != nil {
		t.Fatalf("buildRPM: %v", err)
	}

	pkg, err := rpm.Read(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("rpm.Read: %v", err)
	}
	if pkg.Name() != "tunnel-agent" || pkg.Version() != "1.2.3" || pkg.Release() != "14.g801bce5" {
		t.Errorf("unexpected NEVRA: %s %s %s", pkg.Name(), pkg.Version(), pkg.Release())
	}
	if pkg.Architecture() != "x86_64" || pkg.OperatingSystem() != "linux" {
		t.Errorf("unexpected arch/os: %s/%s", pkg.Architecture(), pkg.OperatingSystem())
	}
	if !strings.Contains(pkg.PreInstallScript(), "useradd") {
		t.Errorf("prein script missing useradd:\n%s", pkg.PreInstallScript())
	}
	if !strings.Contains(pkg.PostInstallScript(), "systemctl daemon-reload") || !strings.Contains(pkg.PostInstallScript(), "systemctl enable --now") {
		t.Errorf("postin script missing systemd handling:\n%s", pkg.PostInstallScript())
	}
	if !strings.Contains(pkg.PreUninstallScript(), "systemctl stop") {
		t.Errorf("preun script missing systemctl stop:\n%s", pkg.PreUninstallScript())
	}
	if !strings.Contains(pkg.PostUninstallScript(), "systemctl daemon-reload") {
		t.Errorf("postun script missing daemon-reload:\n%s", pkg.PostUninstallScript())
	}

	byName := map[string]int{}
	for i, f := range pkg.Files() {
		byName[f.Name()] = i
	}
	want := map[string]struct {
		mode  os.FileMode
		dir   bool
		size  int64
		flags int64
	}{
		"/etc/tunnel-fly":                              {0o750, true, 0, 0},
		"/etc/tunnel-fly/agent.yaml":                   {0o640, false, int64(len(tmplAgentYAML)), rpm.FileFlagConfig},
		"/etc/tunnel-fly/agent.env":                    {0o600, false, int64(len(tmplAgentEnv)), rpm.FileFlagConfig},
		"/usr/lib/systemd/system/tunnel-agent.service": {0o644, false, int64(len(tmplService)), 0},
		"/usr/local/bin/tunnel-agent":                  {0o755, false, int64(len(binary)), 0},
	}
	if len(byName) != len(want) {
		t.Errorf("rpm has %d files, want %d", len(byName), len(want))
	}
	for name, w := range want {
		idx, ok := byName[name]
		if !ok {
			t.Errorf("rpm missing %s", name)
			continue
		}
		f := pkg.Files()[idx]
		if f.IsDir() != w.dir {
			t.Errorf("%s IsDir = %v, want %v", name, f.IsDir(), w.dir)
		}
		if f.Mode()&0o777 != w.mode {
			t.Errorf("%s mode = %o, want %o", name, f.Mode()&0o777, w.mode)
		}
		if !w.dir && f.Size() != w.size {
			t.Errorf("%s size = %d, want %d", name, f.Size(), w.size)
		}
		if f.Flags()&w.flags != w.flags {
			t.Errorf("%s flags = %d, want config flag %d", name, f.Flags(), w.flags)
		}
	}
	// Directory and config files must carry the tunnel-fly group.
	if f := pkg.Files()[byName["/etc/tunnel-fly"]]; f.Group() != "tunnel-fly" {
		t.Errorf("/etc/tunnel-fly group = %q, want tunnel-fly", f.Group())
	}
	if f := pkg.Files()[byName["/etc/tunnel-fly/agent.yaml"]]; f.Owner() != "root" || f.Group() != "tunnel-fly" {
		t.Errorf("agent.yaml owner = %s:%s, want root:tunnel-fly", f.Owner(), f.Group())
	}
}

func TestBuildArchives(t *testing.T) {
	mtime := time.Unix(1700000000, 0).UTC()
	binary := []byte("FAKE-AGENT-BINARY-PAYLOAD")

	linuxPkg, err := buildLinuxTarGz("tunnel-agent", "amd64", "1.2.3", binary, mtime)
	if err != nil {
		t.Fatalf("buildLinuxTarGz: %v", err)
	}
	root := "tunnel-agent-1.2.3-linux-amd64/"
	entries := readTarGz(t, linuxPkg)
	want := map[string]struct {
		mode int64
		dir  bool
		body []byte
	}{
		root:                          {0o755, true, nil},
		root + "README.md":            {0o644, false, []byte(tmplReadmeLinux)},
		root + "agent.env.example":    {0o600, false, []byte(tmplAgentEnv)},
		root + "agent.yaml":           {0o640, false, []byte(tmplAgentYAML)},
		root + "install.sh":           {0o755, false, []byte(tmplInstallSh)},
		root + "tunnel-agent":         {0o755, false, binary},
		root + "tunnel-agent.service": {0o644, false, []byte(tmplService)},
	}
	if len(entries) != len(want) {
		t.Errorf("linux tar.gz has %d entries, want %d", len(entries), len(want))
	}
	for name, w := range want {
		got, ok := entries[name]
		if !ok {
			t.Errorf("linux tar.gz missing %s", name)
			continue
		}
		if got.mode&0o777 != w.mode || got.dir != w.dir || !bytes.Equal(got.body, w.body) {
			t.Errorf("%s mismatch: mode=%o dir=%v len=%d", name, got.mode&0o777, got.dir, len(got.body))
		}
	}

	darwinPkg, err := buildDarwinTarGz("tunnel-agent", "arm64", "1.2.3", binary, mtime)
	if err != nil {
		t.Fatalf("buildDarwinTarGz: %v", err)
	}
	droot := "tunnel-agent-1.2.3-darwin-arm64/"
	dEntries := readTarGz(t, darwinPkg)
	for _, name := range []string{droot + "README.txt", droot + "agent.yaml.example", droot + "tunnel-agent"} {
		if _, ok := dEntries[name]; !ok {
			t.Errorf("darwin tar.gz missing %s", name)
		}
	}
	if !bytes.Equal(dEntries[droot+"tunnel-agent"].body, binary) {
		t.Errorf("darwin binary content mismatch")
	}

	zipPkg, err := buildWindowsZip("tunnel-agent", "amd64", "1.2.3", binary, mtime)
	if err != nil {
		t.Fatalf("buildWindowsZip: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipPkg), int64(len(zipPkg)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	wroot := "tunnel-agent-1.2.3-windows-amd64/"
	zfiles := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open zip %s: %v", f.Name, err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		zfiles[f.Name] = b
	}
	if !bytes.Equal(zfiles[wroot+"tunnel-agent.exe"], binary) {
		t.Errorf("windows zip binary mismatch")
	}
	if string(zfiles[wroot+"agent.yaml.example"]) != tmplPortableYAML {
		t.Errorf("windows zip config sample mismatch")
	}
	if string(zfiles[wroot+"README.txt"]) != tmplReadmeWindows {
		t.Errorf("windows zip README mismatch")
	}
}

func TestRunProducesPackagesForAllTargets(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "agent.bin")
	if err := os.WriteFile(bin, []byte("fake-agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(tmp, "packages")
	targets := []struct{ os, arch string }{
		{"linux", "amd64"}, {"linux", "arm64"}, {"linux", "loong64"}, {"linux", "386"},
		{"windows", "amd64"}, {"windows", "arm64"},
		{"darwin", "amd64"}, {"darwin", "arm64"},
	}
	for _, tg := range targets {
		err := run(cliOptions{
			binPath: bin, osName: tg.os, arch: tg.arch,
			version: "v1.0.2-14-g801bce5", outDir: out, name: "tunnel-agent", epoch: 1700000000,
		})
		if err != nil {
			t.Fatalf("run(%s/%s): %v", tg.os, tg.arch, err)
		}
	}
	ver := "1.0.2.14.g801bce5"
	expected := []string{
		fmt.Sprintf("tunnel-agent_%s_amd64.deb", ver),
		fmt.Sprintf("tunnel-agent-%s-14.g801bce5.x86_64.rpm", "1.0.2"),
		fmt.Sprintf("tunnel-agent-%s-linux-amd64.tar.gz", ver),
		fmt.Sprintf("tunnel-agent_%s_arm64.deb", ver),
		fmt.Sprintf("tunnel-agent-%s-14.g801bce5.aarch64.rpm", "1.0.2"),
		fmt.Sprintf("tunnel-agent-%s-linux-arm64.tar.gz", ver),
		fmt.Sprintf("tunnel-agent_%s_loong64.deb", ver),
		fmt.Sprintf("tunnel-agent-%s-14.g801bce5.loongarch64.rpm", "1.0.2"),
		fmt.Sprintf("tunnel-agent-%s-linux-loong64.tar.gz", ver),
		fmt.Sprintf("tunnel-agent_%s_i386.deb", ver),
		fmt.Sprintf("tunnel-agent-%s-14.g801bce5.i686.rpm", "1.0.2"),
		fmt.Sprintf("tunnel-agent-%s-linux-386.tar.gz", ver),
		fmt.Sprintf("tunnel-agent-%s-windows-amd64.zip", ver),
		fmt.Sprintf("tunnel-agent-%s-windows-arm64.zip", ver),
		fmt.Sprintf("tunnel-agent-%s-darwin-amd64.tar.gz", ver),
		fmt.Sprintf("tunnel-agent-%s-darwin-arm64.tar.gz", ver),
	}
	for _, name := range expected {
		st, err := os.Stat(filepath.Join(out, name))
		if err != nil {
			t.Errorf("expected package %s: %v", name, err)
			continue
		}
		if st.Size() == 0 {
			t.Errorf("package %s is empty", name)
		}
	}
	entries, _ := os.ReadDir(out)
	if len(entries) != len(expected) {
		t.Errorf("got %d files in output dir, want %d", len(entries), len(expected))
	}
}

func TestServiceUnitMatchesRepoFile(t *testing.T) {
	repoUnit, err := os.ReadFile(filepath.Join("..", "..", "tunnel-agent.service"))
	if err != nil {
		t.Fatalf("read repo tunnel-agent.service: %v", err)
	}
	if strings.TrimSpace(string(repoUnit)) != strings.TrimSpace(tmplService) {
		t.Errorf("tunnel-client/tunnel-agent.service differs from build/agentpkg/templates/tunnel-agent.service; keep them in sync")
	}
}

func TestShellScriptsSyntax(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	scripts := map[string]string{
		"install.sh": tmplInstallSh,
		"postinst":   debPostinst,
		"prerm":      debPrerm,
		"postrm":     debPostrm,
		"prein":      rpmPrein,
		"postin":     rpmPostin,
		"preun":      rpmPreun,
		"postun":     rpmPostun,
	}
	for name, body := range scripts {
		cmd := exec.Command(sh, "-n")
		cmd.Stdin = strings.NewReader(body)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s syntax error: %v\n%s", name, err, out)
		}
	}
}
