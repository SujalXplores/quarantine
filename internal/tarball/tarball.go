// Package tarball reads an npm package tarball in memory: gzip, tar, the
// manifest, and the unpacked size. Nothing is ever written to disk.
package tarball

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// Limits bound what a single tarball may expand to. They exist so a
// decompression bomb cannot take the proxy down.
const (
	MaxUnpackedBytes = 512 << 20
	MaxFiles         = 200000
	MaxManifestBytes = 4 << 20
)

// ScriptNames are the package.json script keys npm runs during an install,
// in the order npm runs them.
var ScriptNames = []string{"preinstall", "install", "postinstall"}

// Info is what the tarball turned out to contain.
type Info struct {
	Name         string
	Version      string
	Scripts      map[string]string
	UnpackedSize int64
	Files        int
	ManifestPath string
}

// InstallScripts returns the install lifecycle scripts the manifest declares,
// in npm's execution order.
func (i Info) InstallScripts() []string {
	var out []string
	for _, name := range ScriptNames {
		if strings.TrimSpace(i.Scripts[name]) != "" {
			out = append(out, name)
		}
	}
	return out
}

// ScriptBody returns the command declared for a script name.
func (i Info) ScriptBody(name string) string { return i.Scripts[name] }

// ErrNoManifest is returned when the archive has no package.json at the root
// of its single top level directory.
var ErrNoManifest = errors.New("tarball: no package.json found at the archive root")

type manifest struct {
	Name    string            `json:"name"`
	Version string            `json:"version"`
	Scripts map[string]string `json:"scripts"`
}

// Inspect decompresses data and walks it in memory, returning the manifest and
// the unpacked size.
func Inspect(ctx context.Context, data []byte) (Info, error) {
	if err := ctx.Err(); err != nil {
		return Info{}, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return Info{}, fmt.Errorf("tarball: gzip: %w", err)
	}
	defer zr.Close()

	var (
		info    Info
		raw     []byte
		rawPath string
	)
	tr := tar.NewReader(io.LimitReader(zr, MaxUnpackedBytes+1))
	for {
		if err := ctx.Err(); err != nil {
			return Info{}, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Info{}, fmt.Errorf("tarball: tar: %w", err)
		}
		info.Files++
		if info.Files > MaxFiles {
			return Info{}, fmt.Errorf("tarball: archive holds more than %d entries", MaxFiles)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		info.UnpackedSize += hdr.Size
		if info.UnpackedSize > MaxUnpackedBytes {
			return Info{}, fmt.Errorf("tarball: unpacked size exceeds %d bytes", int64(MaxUnpackedBytes))
		}
		clean := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if !isRootManifest(clean) {
			continue
		}
		if raw != nil {
			continue
		}
		if hdr.Size > MaxManifestBytes {
			return Info{}, fmt.Errorf("tarball: %s is %d bytes, limit is %d", clean, hdr.Size, int64(MaxManifestBytes))
		}
		body, err := io.ReadAll(io.LimitReader(tr, MaxManifestBytes))
		if err != nil {
			return Info{}, fmt.Errorf("tarball: read %s: %w", clean, err)
		}
		raw, rawPath = body, clean
	}
	if raw == nil {
		return Info{}, ErrNoManifest
	}

	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Info{}, fmt.Errorf("tarball: parse %s: %w", rawPath, err)
	}
	info.Name = m.Name
	info.Version = m.Version
	info.Scripts = m.Scripts
	info.ManifestPath = rawPath
	if info.Scripts == nil {
		info.Scripts = map[string]string{}
	}
	return info, nil
}

// isRootManifest reports whether name is the package.json directly inside the
// archive's single top level directory, which is where npm puts it.
func isRootManifest(name string) bool {
	parts := strings.Split(name, "/")
	return len(parts) == 2 && parts[1] == "package.json" && parts[0] != "" && parts[0] != ".." && parts[0] != "."
}

// ScriptSummary renders the install scripts as "name: body" lines for an error
// message, with long bodies elided.
func (i Info) ScriptSummary() string {
	names := i.InstallScripts()
	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, n+": "+elide(i.Scripts[n], 120))
	}
	return strings.Join(parts, "; ")
}

func elide(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
