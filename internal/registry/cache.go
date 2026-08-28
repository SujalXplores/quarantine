package registry

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Cache stores raw upstream packuments on disk so offline mode and the audit
// command have something to resolve against.
type Cache struct {
	dir string
}

// NewCache creates the cache directory if it does not exist.
func NewCache(dir string) (*Cache, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("registry: create packument cache %s: %w", dir, err)
	}
	return &Cache{dir: dir}, nil
}

// Dir returns the directory the cache lives in.
func (c *Cache) Dir() string { return c.dir }

func (c *Cache) path(name string) string {
	return filepath.Join(c.dir, url.PathEscape(name)+".json")
}

// Load returns the cached packument bytes for name.
func (c *Cache) Load(name string) ([]byte, error) {
	b, err := os.ReadFile(c.path(name))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%s: %w", name, ErrNotFound)
		}
		return nil, fmt.Errorf("registry: read cached packument for %s: %w", name, err)
	}
	return b, nil
}

// Save writes body atomically so a crash cannot leave a half written
// packument behind.
func (c *Cache) Save(name string, body []byte) error {
	tmp, err := os.CreateTemp(c.dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("registry: create temp packument: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return fmt.Errorf("registry: write temp packument: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("registry: sync temp packument: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("registry: close temp packument: %w", err)
	}
	if err := os.Rename(tmpName, c.path(name)); err != nil {
		return fmt.Errorf("registry: rename packument into place: %w", err)
	}
	return nil
}

// Names lists the packages held in the cache, sorted.
func (c *Cache) Names() ([]string, error) {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return nil, fmt.Errorf("registry: list packument cache: %w", err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		name, err := url.PathUnescape(strings.TrimSuffix(e.Name(), ".json"))
		if err != nil {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}
