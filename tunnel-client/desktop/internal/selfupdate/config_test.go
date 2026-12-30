package selfupdate

import (
	"net/url"
	"testing"

	"github.com/wailsapp/wails/v3/pkg/updater"
	"github.com/wailsapp/wails/v3/pkg/updater/providers/github"
)

func TestNormalizeVersion(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "dev"},
		{"v1.2.3", "v1.2.3"},
		{"1.2.3", "1.2.3"},
		{"v1.2.3-4-gdeadbee", "v1.2.3+4.gdeadbee"},
		{"V1.2.3-12-gabc1234", "V1.2.3+12.gabc1234"},
		{"dev", "dev"},
	}
	for _, c := range cases {
		if got := normalizeVersion(c.in); got != c.want {
			t.Errorf("normalizeVersion(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestMatchAsset(t *testing.T) {
	assets := []github.ReleaseAsset{
		{Name: "checksums.txt"},
		{Name: "tunnel-agent-linux-amd64.tar.gz"},
		{Name: "TunnelFly.zip"},
	}
	req := updater.CheckRequest{Platform: "windows", Arch: "amd64"}
	if got := matchAsset(req, assets); got != 2 {
		t.Fatalf("matchAsset(windows/amd64) = %d, want 2", got)
	}
	if got := matchAsset(updater.CheckRequest{Platform: "linux", Arch: "amd64"}, assets); got != -1 {
		t.Fatalf("matchAsset(linux/amd64) = %d, want -1", got)
	}
	if got := matchAsset(updater.CheckRequest{Platform: "windows", Arch: "arm64"}, assets); got != -1 {
		t.Fatalf("matchAsset(windows/arm64) = %d, want -1", got)
	}
	assets = []github.ReleaseAsset{
		{Name: "tunnel-visitor-svc-windows-amd64.exe"},
		{Name: "TunnelFly-windows-amd64.zip"},
	}
	if got := matchAsset(req, assets); got != 1 {
		t.Fatalf("matchAsset(TunnelFly-windows-amd64.zip) = %d, want 1", got)
	}
}

func TestParseReleaseDownloadURL(t *testing.T) {
	u, _ := url.Parse("https://github.com/xywendz/tunnel-fly/releases/download/v1.0.0/TunnelFly.zip")
	tag, name, ok := parseReleaseDownloadURL(u, repository)
	if !ok || tag != "v1.0.0" || name != "TunnelFly.zip" {
		t.Fatalf("parseReleaseDownloadURL = (%q, %q, %v)", tag, name, ok)
	}
	u, _ = url.Parse("https://api.github.com/repos/xywendz/tunnel-fly/releases/assets/123")
	if _, _, ok := parseReleaseDownloadURL(u, repository); ok {
		t.Fatal("API URL should not be rewritten")
	}
	u, _ = url.Parse("https://github.com/other/repo/releases/download/v1.0.0/TunnelFly.zip")
	if _, _, ok := parseReleaseDownloadURL(u, repository); ok {
		t.Fatal("other repository URL should not be rewritten")
	}
}
