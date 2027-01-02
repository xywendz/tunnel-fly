package main

import (
	"bytes"
	"fmt"
	"time"

	"github.com/google/rpmpack"
)

type rpmOptions struct {
	Name        string
	Version     string
	Release     string
	Arch        string
	Summary     string
	Description string
	License     string
	MTime       time.Time
}

// buildRPM builds a binary RPM package using the pure-Go rpmpack writer.
// Configuration files are flagged as %config, and the pre/post scriptlets
// mirror the deb maintainer scripts (create user, directories, systemd
// daemon-reload, enable/restart once a pairing token is configured).
func buildRPM(opts rpmOptions, files []pkgFile, scripts rpmScripts) ([]byte, error) {
	meta := rpmpack.RPMMetaData{
		Name:        opts.Name,
		Version:     opts.Version,
		Release:     opts.Release,
		Arch:        opts.Arch,
		OS:          "linux",
		Summary:     opts.Summary,
		Description: opts.Description,
		Licence:     opts.License,
		Vendor:      "TunnelFly",
		Packager:    "TunnelFly",
		Group:       "Applications/System",
		BuildTime:   opts.MTime,
		Epoch:       rpmpack.NoEpoch,
		Compressor:  "gzip",
	}
	r, err := rpmpack.NewRPM(meta)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		rf := rpmpack.RPMFile{
			Name:  f.Path,
			Owner: f.Owner,
			Group: f.Group,
			MTime: uint32(f.MTime.Unix()),
		}
		if f.Dir {
			rf.Mode = uint(f.Mode.Perm()) | 0o040000
			rf.Type = rpmpack.GenericFile
		} else {
			rf.Mode = uint(f.Mode.Perm())
			rf.Body = f.Content
			if f.Config {
				rf.Type = rpmpack.ConfigFile
			} else {
				rf.Type = rpmpack.GenericFile
			}
		}
		r.AddFile(rf)
	}
	if scripts.PreIn != "" {
		r.AddPrein(scripts.PreIn)
	}
	if scripts.PostIn != "" {
		r.AddPostin(scripts.PostIn)
	}
	if scripts.PreUn != "" {
		r.AddPreun(scripts.PreUn)
	}
	if scripts.PostUn != "" {
		r.AddPostun(scripts.PostUn)
	}

	var buf bytes.Buffer
	if err := r.Write(&buf); err != nil {
		return nil, fmt.Errorf("write rpm: %w", err)
	}
	return buf.Bytes(), nil
}
