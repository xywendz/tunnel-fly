package selfupdate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// githubAssetTransport routes release asset downloads through the GitHub API
// asset endpoint. Some networks can reach api.github.com but block the
// github.com/.../releases/download host; the bytes and checksum verification
// stay identical. If the API endpoint fails, it falls back to a direct GET.
type githubAssetTransport struct {
	base     http.RoundTripper
	apiBase  string
	repo     string
	mu       sync.Mutex
	ids      map[string]int64
	lookup   *http.Client
	fallback *http.Client
}

func newGitHubAssetTransport(base http.RoundTripper, apiBase string) *githubAssetTransport {
	if base == nil {
		base = http.DefaultTransport
	}
	apiBase = strings.TrimRight(apiBase, "/")
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	return &githubAssetTransport{
		base:     base,
		apiBase:  apiBase,
		repo:     repository,
		ids:      make(map[string]int64),
		lookup:   &http.Client{Transport: base, Timeout: 15 * time.Second},
		fallback: &http.Client{Transport: base, Timeout: 10 * time.Minute},
	}
}

func (t *githubAssetTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tag, name, ok := parseReleaseDownloadURL(req.URL, t.repo)
	if !ok || req.Method != http.MethodGet {
		return t.base.RoundTrip(req)
	}
	id, err := t.assetID(req.Context(), tag, name)
	if err == nil {
		out := req.Clone(req.Context())
		out.URL, err = url.Parse(fmt.Sprintf("%s/repos/%s/releases/assets/%d", t.apiBase, t.repo, id))
		if err == nil {
			out.Host = out.URL.Host
			out.Header.Set("Accept", "application/octet-stream")
			resp, roundTripErr := t.base.RoundTrip(out)
			if roundTripErr == nil && resp.StatusCode < 400 {
				return resp, nil
			}
			if resp != nil {
				_ = resp.Body.Close()
			}
			if roundTripErr != nil {
				err = roundTripErr
			} else {
				err = fmt.Errorf("API asset download returned HTTP %d", resp.StatusCode)
			}
		}
	}
	log.Printf("selfupdate: cannot resolve %s/%s via API, falling back to direct download: %v", tag, name, err)
	return t.fallback.Do(req)
}

func (t *githubAssetTransport) assetID(ctx context.Context, tag, name string) (int64, error) {
	key := tag + "\x00" + name
	t.mu.Lock()
	defer t.mu.Unlock()
	if id, ok := t.ids[key]; ok {
		return id, nil
	}

	endpoint := fmt.Sprintf("%s/repos/%s/releases/tags/%s", t.apiBase, t.repo, url.PathEscape(tag))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := t.lookup.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("GitHub API release %s returned HTTP %d", tag, resp.StatusCode)
	}

	var payload struct {
		Assets []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return 0, err
	}
	for _, asset := range payload.Assets {
		if asset.Name == name {
			t.ids[key] = asset.ID
			return asset.ID, nil
		}
	}
	return 0, fmt.Errorf("release %s has no asset %s", tag, name)
}

func parseReleaseDownloadURL(u *url.URL, repo string) (tag, name string, ok bool) {
	if u == nil || !strings.EqualFold(u.Host, "github.com") {
		return "", "", false
	}
	prefix := "/" + repo + "/releases/download/"
	if !strings.HasPrefix(u.Path, prefix) {
		return "", "", false
	}
	parts := strings.SplitN(strings.TrimPrefix(u.Path, prefix), "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}
