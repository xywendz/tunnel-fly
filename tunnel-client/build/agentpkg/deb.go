package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

type debOptions struct {
	Name        string
	Version     string
	Arch        string
	Maintainer  string
	Description string
	LongDesc    string
	MTime       time.Time
}

// tarEntry is a single entry for the tar.gz helpers below.
type tarEntry struct {
	Name    string
	Mode    int64
	Body    []byte
	Dir     bool
	ModTime time.Time
	Uid     int
	Gid     int
	Uname   string
	Gname   string
}

func writeTarGz(entries []tarEntry) ([]byte, error) {
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:    e.Name,
			Mode:    e.Mode,
			ModTime: e.ModTime,
			Uid:     e.Uid,
			Gid:     e.Gid,
			Uname:   e.Uname,
			Gname:   e.Gname,
			Format:  tar.FormatGNU,
		}
		if e.Dir {
			hdr.Typeflag = tar.TypeDir
			if !strings.HasSuffix(hdr.Name, "/") {
				hdr.Name += "/"
			}
			hdr.Size = 0
		} else {
			hdr.Typeflag = tar.TypeReg
			hdr.Size = int64(len(e.Body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if !e.Dir {
			if _, err := tw.Write(e.Body); err != nil {
				return nil, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type arMember struct {
	Name  string
	Data  []byte
	MTime int64
}

// buildAr assembles a SysV ar archive as used by .deb files.
func buildAr(members []arMember) []byte {
	var buf bytes.Buffer
	buf.WriteString("!<arch>\n")
	for _, m := range members {
		hdr := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8s%-10d`\n", m.Name, m.MTime, 0, 0, "100644", len(m.Data))
		buf.WriteString(hdr)
		buf.Write(m.Data)
		if len(m.Data)%2 == 1 {
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes()
}

// buildDeb builds a binary Debian package (.deb): ar archive containing
// debian-binary, control.tar.gz (control, md5sums, conffiles, maintainer
// scripts) and data.tar.gz (installed files).
func buildDeb(opts debOptions, files []pkgFile, scripts map[string]string) ([]byte, error) {
	mtime := opts.MTime.Truncate(time.Second).UTC()

	var (
		installedSize int64
		conffiles     []string
		md5lines      []string
	)
	for _, f := range files {
		if f.Dir {
			continue
		}
		installedSize += int64(len(f.Content))
		if f.Config {
			conffiles = append(conffiles, f.Path)
			continue
		}
		sum := md5.Sum(f.Content)
		md5lines = append(md5lines, fmt.Sprintf("%s  %s", hex.EncodeToString(sum[:]), strings.TrimPrefix(f.Path, "/")))
	}
	sort.Strings(conffiles)
	sort.Strings(md5lines)

	installedKiB := (installedSize + 1023) / 1024
	var control strings.Builder
	fmt.Fprintf(&control, "Package: %s\n", opts.Name)
	fmt.Fprintf(&control, "Version: %s\n", opts.Version)
	fmt.Fprintf(&control, "Architecture: %s\n", opts.Arch)
	fmt.Fprintf(&control, "Maintainer: %s\n", opts.Maintainer)
	fmt.Fprintf(&control, "Installed-Size: %d\n", installedKiB)
	fmt.Fprintf(&control, "Section: net\n")
	fmt.Fprintf(&control, "Priority: optional\n")
	fmt.Fprintf(&control, "Description: %s\n", opts.Description)
	control.WriteString(indentDebDescription(opts.LongDesc))
	control.WriteString("\n")

	// control.tar.gz
	ctrlEntries := []tarEntry{
		{Name: "./", Mode: 0o755, Dir: true, ModTime: mtime, Uname: "root", Gname: "root"},
		{Name: "./conffiles", Mode: 0o644, Body: []byte(strings.Join(conffiles, "\n") + "\n"), ModTime: mtime, Uname: "root", Gname: "root"},
		{Name: "./control", Mode: 0o644, Body: []byte(control.String()), ModTime: mtime, Uname: "root", Gname: "root"},
		{Name: "./md5sums", Mode: 0o644, Body: []byte(strings.Join(md5lines, "\n") + "\n"), ModTime: mtime, Uname: "root", Gname: "root"},
	}
	scriptNames := make([]string, 0, len(scripts))
	for name := range scripts {
		scriptNames = append(scriptNames, name)
	}
	sort.Strings(scriptNames)
	for _, name := range scriptNames {
		ctrlEntries = append(ctrlEntries, tarEntry{
			Name:    "./" + name,
			Mode:    0o755,
			Body:    []byte(scripts[name]),
			ModTime: mtime,
			Uname:   "root",
			Gname:   "root",
		})
	}
	sort.Slice(ctrlEntries, func(i, j int) bool { return ctrlEntries[i].Name < ctrlEntries[j].Name })
	controlTarGz, err := writeTarGz(ctrlEntries)
	if err != nil {
		return nil, err
	}

	// data.tar.gz: always root:root in the archive (dpkg unpacks before
	// postinst runs); postinst applies the final group/mode for config files.
	dataEntries := make([]tarEntry, 0, len(files))
	for _, f := range files {
		name := "./" + strings.TrimPrefix(f.Path, "/")
		if f.Dir {
			dataEntries = append(dataEntries, tarEntry{
				Name: name, Mode: int64(f.Mode.Perm()), Dir: true, ModTime: mtime, Uname: "root", Gname: "root",
			})
			continue
		}
		dataEntries = append(dataEntries, tarEntry{
			Name: name, Mode: int64(f.Mode.Perm()), Body: f.Content, ModTime: mtime, Uname: "root", Gname: "root",
		})
	}
	sort.Slice(dataEntries, func(i, j int) bool { return dataEntries[i].Name < dataEntries[j].Name })
	dataTarGz, err := writeTarGz(dataEntries)
	if err != nil {
		return nil, err
	}

	return buildAr([]arMember{
		{Name: "debian-binary", Data: []byte("2.0\n"), MTime: mtime.Unix()},
		{Name: "control.tar.gz", Data: controlTarGz, MTime: mtime.Unix()},
		{Name: "data.tar.gz", Data: dataTarGz, MTime: mtime.Unix()},
	}), nil
}

func indentDebDescription(long string) string {
	lines := strings.Split(strings.TrimRight(long, "\n"), "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			lines[i] = " ."
		} else {
			lines[i] = " " + line
		}
	}
	return strings.Join(lines, "\n")
}
