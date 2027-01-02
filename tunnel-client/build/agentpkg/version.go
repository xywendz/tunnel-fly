package main

import "strings"

// pkgVersion holds the normalized version strings used by the different
// package formats. Package metadata is stricter than file names:
//   - Debian versions must start with a digit and only allow [0-9A-Za-z.+~-].
//   - RPM Version/Release must not contain '-'.
type pkgVersion struct {
	// File is the filename-safe version (starts with a digit, no '-').
	File string
	// Deb is the Debian Version field.
	Deb string
	// RPM is the RPM Version field.
	RPM string
	// RPMRel is the RPM Release field.
	RPMRel string
}

// parseVersion normalizes a raw version string such as "v1.2.3",
// "v1.0.2-14-g801bce5" (git describe) or "801bce5".
func parseVersion(raw string) pkgVersion {
	v := strings.TrimSpace(raw)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	if v == "" {
		v = "0.0.0"
	}

	file := sanitizeVersion(v)
	if file == "" {
		file = "0.0.0"
	}
	deb := file
	if deb[0] < '0' || deb[0] > '9' {
		deb = "0.0.0+" + deb
		file = deb
	}

	// "1.2.3-4-gabc" -> RPM Version "1.2.3", Release "4.gabc".
	rpmVer, rpmRel := file, "1"
	if i := strings.Index(v, "-"); i > 0 {
		head := sanitizeVersion(v[:i])
		tail := sanitizeVersion(v[i+1:])
		if head != "" && tail != "" {
			rpmVer, rpmRel = head, tail
		}
	}
	if rpmVer[0] < '0' || rpmVer[0] > '9' {
		rpmVer = "0.0.0+" + rpmVer
	}

	return pkgVersion{File: file, Deb: deb, RPM: rpmVer, RPMRel: rpmRel}
}

// sanitizeVersion keeps characters accepted by Debian/RPM versions and maps
// everything else (including '-') to '.'.
func sanitizeVersion(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			b.WriteRune(r)
		case r == '.', r == '+', r == '~', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('.')
		}
	}
	out := strings.Trim(b.String(), ".")
	for strings.Contains(out, "..") {
		out = strings.ReplaceAll(out, "..", ".")
	}
	return strings.Trim(out, ".")
}
