// Package cas is the content addressed tarball store and its append only
// sidecar index.
package cas

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Entry is one recorded name@version: what it hashed to, who published it,
// when, and what came out of the tarball.
type Entry struct {
	Name           string
	Version        string
	Digest         string
	Publisher      string
	Published      time.Time
	UnpackedSize   int64
	InstallScripts []string
}

// Key is the index key for an entry.
func (e Entry) Key() string { return e.Name + "@" + e.Version }

// Store holds tarballs keyed by the hex SHA-512 of their bytes, plus an index
// of what was seen. It is safe for concurrent use.
type Store struct {
	root string

	mu      sync.RWMutex
	entries map[string]Entry
	log     *os.File
	logSize int64

	// TruncatedAt is the byte offset the index was cut back to during replay,
	// or -1 if the whole log was intact.
	TruncatedAt int64
}

// Open opens or creates a store rooted at dir and replays the index. A
// truncated or corrupt tail is cut off rather than treated as fatal, because
// refusing to start over a half written record would strand the cache.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o755); err != nil {
		return nil, fmt.Errorf("cas: create blob root: %w", err)
	}
	s := &Store{root: dir, entries: map[string]Entry{}, TruncatedAt: -1}
	if err := s.replay(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(s.indexPath(), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("cas: open index: %w", err)
	}
	s.log = f
	return s, nil
}

// Close flushes and closes the index.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.log == nil {
		return nil
	}
	err := s.log.Close()
	s.log = nil
	if err != nil {
		return fmt.Errorf("cas: close index: %w", err)
	}
	return nil
}

// Root returns the directory the store lives in.
func (s *Store) Root() string { return s.root }

func (s *Store) indexPath() string { return filepath.Join(s.root, "index.log") }

func (s *Store) blobPath(digest string) string {
	return filepath.Join(s.root, "blobs", digest[0:2], digest[2:4], digest)
}

// Digest returns the lowercase hex SHA-512 of b, which is the store key.
func Digest(b []byte) string {
	sum := sha512.Sum512(b)
	return hex.EncodeToString(sum[:])
}

// IntegrityToHex converts an npm "sha512-<base64>" integrity string into the
// hex digest used as a store key.
func IntegrityToHex(integrity string) (string, error) {
	alg, b64, ok := strings.Cut(strings.TrimSpace(integrity), "-")
	if !ok {
		return "", fmt.Errorf("integrity %q is not in <algorithm>-<base64> form", integrity)
	}
	if alg != "sha512" {
		return "", fmt.Errorf("integrity algorithm %q is not supported, quarantine verifies sha512 only", alg)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", fmt.Errorf("integrity %q has undecodable base64: %w", integrity, err)
	}
	if len(raw) != sha512.Size {
		return "", fmt.Errorf("integrity %q decodes to %d bytes, sha512 is %d", integrity, len(raw), sha512.Size)
	}
	return hex.EncodeToString(raw), nil
}

// HexToIntegrity renders a hex digest back as an npm integrity string.
func HexToIntegrity(digest string) (string, error) {
	raw, err := hex.DecodeString(digest)
	if err != nil {
		return "", fmt.Errorf("digest %q is not hex: %w", digest, err)
	}
	return "sha512-" + base64.StdEncoding.EncodeToString(raw), nil
}

// Has reports whether the blob for digest is already stored.
func (s *Store) Has(digest string) bool {
	if !validDigest(digest) {
		return false
	}
	_, err := os.Stat(s.blobPath(digest))
	return err == nil
}

// Get returns the stored bytes for digest.
func (s *Store) Get(ctx context.Context, digest string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validDigest(digest) {
		return nil, fmt.Errorf("cas: %q is not a sha512 hex digest", digest)
	}
	b, err := os.ReadFile(s.blobPath(digest))
	if err != nil {
		return nil, fmt.Errorf("cas: read blob %s: %w", digest[:12], err)
	}
	return b, nil
}

// Put stores data and returns its digest. Writing is atomic: a temporary file
// in the destination directory is synced, renamed, and the parent directory is
// synced so the rename itself survives a crash.
func (s *Store) Put(ctx context.Context, data []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	digest := Digest(data)
	dst := s.blobPath(digest)
	if _, err := os.Stat(dst); err == nil {
		return digest, nil
	}
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("cas: create shard %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-"+digest[:12]+"-*")
	if err != nil {
		return "", fmt.Errorf("cas: create temp blob: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return "", fmt.Errorf("cas: write temp blob: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", fmt.Errorf("cas: sync temp blob: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("cas: close temp blob: %w", err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return "", fmt.Errorf("cas: rename blob into place: %w", err)
	}
	// The rename is not durable until the parent directory entry is flushed.
	if err := syncDir(dir); err != nil {
		return "", fmt.Errorf("cas: sync shard directory: %w", err)
	}
	return digest, nil
}

// Lookup returns the recorded entry for name@version.
func (s *Store) Lookup(name, version string) (Entry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.entries[name+"@"+version]
	return e, ok
}

// Entries returns every recorded entry, ordered by name then version.
func (s *Store) Entries() []Entry {
	s.mu.RLock()
	out := make([]Entry, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, e)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// Publishers returns the accounts recorded as having published pkg, sorted.
func (s *Store) Publishers(pkg string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := map[string]bool{}
	for _, e := range s.entries {
		if e.Name == pkg && e.Publisher != "" {
			seen[e.Publisher] = true
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Record appends e to the index and fsyncs it.
func (s *Store) Record(e Entry) error {
	rec, err := encodeRecord(e)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.log == nil {
		return fmt.Errorf("cas: index is closed")
	}
	if _, err := s.log.Write(rec); err != nil {
		return fmt.Errorf("cas: append index record: %w", err)
	}
	if err := s.log.Sync(); err != nil {
		return fmt.Errorf("cas: sync index: %w", err)
	}
	s.logSize += int64(len(rec))
	s.entries[e.Key()] = e
	return nil
}

// Drift is one blob whose bytes no longer hash to the name it is filed under.
type Drift struct {
	Digest string
	Actual string
	Path   string
}

// Report is the result of Verify.
type Report struct {
	Blobs   int
	Bytes   int64
	Missing []Entry
	Drift   []Drift
}

// OK reports whether the store is internally consistent.
func (r Report) OK() bool { return len(r.Missing) == 0 && len(r.Drift) == 0 }

// Verify rehashes every stored blob and cross checks the index against it.
func (s *Store) Verify(ctx context.Context) (Report, error) {
	var rep Report
	blobRoot := filepath.Join(s.root, "blobs")
	err := filepath.Walk(blobRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if cErr := ctx.Err(); cErr != nil {
			return cErr
		}
		if info.IsDir() || strings.HasPrefix(info.Name(), ".tmp-") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("cas: read %s: %w", path, err)
		}
		rep.Blobs++
		rep.Bytes += int64(len(data))
		if actual := Digest(data); actual != info.Name() {
			rep.Drift = append(rep.Drift, Drift{Digest: info.Name(), Actual: actual, Path: path})
		}
		return nil
	})
	if err != nil {
		return rep, err
	}
	for _, e := range s.Entries() {
		if !s.Has(e.Digest) {
			rep.Missing = append(rep.Missing, e)
		}
	}
	sort.Slice(rep.Drift, func(i, j int) bool { return rep.Drift[i].Digest < rep.Drift[j].Digest })
	return rep, nil
}

func validDigest(d string) bool {
	if len(d) != sha512.Size*2 {
		return false
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
