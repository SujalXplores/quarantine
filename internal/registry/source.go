package registry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// MaxBodyBytes caps any single upstream response.
const MaxBodyBytes = 256 << 20

// ErrNotFound is returned when the upstream has no such package or version.
var ErrNotFound = errors.New("registry: not found upstream")

// ErrOffline is returned by the replay-only source for anything not already
// cached.
var ErrOffline = errors.New("registry: offline mode, upstream is disabled")

// Source fetches packuments and tarballs from somewhere upstream.
type Source interface {
	Packument(ctx context.Context, name string) ([]byte, error)
	Tarball(ctx context.Context, name, version, upstreamURL string) ([]byte, error)
	Describe() string
}

// NewSource returns an HTTP source for an http or https spec, and a fixture
// directory source for anything else.
func NewSource(spec string, timeout time.Duration) (Source, error) {
	if strings.HasPrefix(spec, "http://") || strings.HasPrefix(spec, "https://") {
		return NewHTTPSource(spec, timeout), nil
	}
	return NewDirSource(spec)
}

// HTTPSource talks to a real registry over HTTP.
type HTTPSource struct {
	base   string
	client *http.Client
}

// NewHTTPSource returns a source rooted at base.
func NewHTTPSource(base string, timeout time.Duration) *HTTPSource {
	return &HTTPSource{
		base:   strings.TrimRight(base, "/"),
		client: &http.Client{Timeout: timeout},
	}
}

// Describe returns the upstream base URL.
func (s *HTTPSource) Describe() string { return s.base }

// Packument fetches the full packument for name.
func (s *HTTPSource) Packument(ctx context.Context, name string) ([]byte, error) {
	return s.get(ctx, s.base+"/"+url.PathEscape(name))
}

// Tarball fetches upstreamURL, falling back to the conventional registry path
// when the packument did not carry one.
func (s *HTTPSource) Tarball(ctx context.Context, name, version, upstreamURL string) ([]byte, error) {
	if upstreamURL == "" {
		short := name
		if i := strings.LastIndexByte(name, '/'); i >= 0 {
			short = name[i+1:]
		}
		upstreamURL = fmt.Sprintf("%s/%s/-/%s-%s.tgz", s.base, url.PathEscape(name), short, version)
	}
	return s.get(ctx, upstreamURL)
}

func (s *HTTPSource) get(ctx context.Context, target string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, fmt.Errorf("registry: build request for %s: %w", target, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "quarantine")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("registry: fetch %s: %w", target, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%s: %w", target, ErrNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registry: fetch %s: upstream returned %s", target, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("registry: read %s: %w", target, err)
	}
	return body, nil
}

// DirSource serves the offline fixture registry from a directory, so tests and
// the demo need no network at all.
type DirSource struct {
	root string

	mu     sync.Mutex
	served map[string]int
}

// NewDirSource returns a source reading packuments from root/packuments and
// tarballs from root/tarballs.
func NewDirSource(root string) (*DirSource, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("registry: fixture directory %s: %w", root, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("registry: fixture upstream %s is not a directory", root)
	}
	return &DirSource{root: root, served: map[string]int{}}, nil
}

// Describe returns the fixture directory path.
func (s *DirSource) Describe() string { return "fixtures:" + s.root }

// Packument reads root/packuments/<escaped name>.json.
func (s *DirSource) Packument(ctx context.Context, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path := filepath.Join(s.root, "packuments", url.PathEscape(name)+".json")
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%s: %w", name, ErrNotFound)
		}
		return nil, fmt.Errorf("registry: read fixture %s: %w", path, err)
	}
	return b, nil
}

// Tarball reads root/tarballs/<name>-<version>.tgz. When a sibling ".swap"
// file exists it is served from the second fetch onwards, which is how the
// fixture registry reproduces a republished version.
func (s *DirSource) Tarball(ctx context.Context, name, version, _ string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	short := name
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		short = name[i+1:]
	}
	base := filepath.Join(s.root, "tarballs", fmt.Sprintf("%s-%s.tgz", short, version))

	s.mu.Lock()
	key := short + "@" + version
	seen := s.served[key]
	s.served[key] = seen + 1
	s.mu.Unlock()

	path := base
	if seen > 0 {
		if _, err := os.Stat(base + ".swap"); err == nil {
			path = base + ".swap"
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%s@%s: %w", name, version, ErrNotFound)
		}
		return nil, fmt.Errorf("registry: read fixture %s: %w", path, err)
	}
	return b, nil
}

// OfflineSource refuses every upstream fetch, so the proxy can only serve what
// is already cached.
type OfflineSource struct{}

// Describe names the mode.
func (OfflineSource) Describe() string { return "offline (replay only)" }

// Packument always returns ErrOffline.
func (OfflineSource) Packument(context.Context, string) ([]byte, error) { return nil, ErrOffline }

// Tarball always returns ErrOffline.
func (OfflineSource) Tarball(context.Context, string, string, string) ([]byte, error) {
	return nil, ErrOffline
}
