package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"quarantine/internal/registry"
)

// audit resolves a manifest's dependency tree without invoking npm, evaluates
// every package it lands on, and exits non-zero if anything is blocked.
func audit(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var dev *bool
	s, positional, err := start("audit", args, stdout, stderr, func(fs *flag.FlagSet) {
		dev = fs.Bool("dev", true, "include devDependencies of the root manifest")
	})
	if err != nil {
		return err
	}
	defer s.close()

	if len(positional) > 1 {
		return fmt.Errorf("audit takes at most one directory, got %d", len(positional))
	}
	dir := "."
	if len(positional) == 1 {
		dir = positional[0]
	}

	roots, err := readManifest(filepath.Join(dir, "package.json"), *dev)
	if err != nil {
		return err
	}

	r := &treeResolver{
		ctx:    ctx,
		cache:  s.cache,
		store:  s.store,
		engine: s.engine,
		docs:   map[string]*registry.Packument{},
	}
	// Upstream is optional: without it, audit reports from the local cache and
	// says so, rather than pretending it saw everything.
	if s.upstream != "" {
		if src, err := s.source(30 * time.Second); err == nil {
			r.source = src
		}
	}

	t, err := r.resolve(roots)
	if err != nil {
		return err
	}
	return printAudit(stdout, s.style, dir, s.upstream, t)
}

// dependencySpec is one entry from a manifest, before the range is resolved.
type dependencySpec struct {
	name  string
	spec  string
	isDev bool
}

// readManifest reads the dependency ranges out of a package.json. Order is
// made deterministic so two runs over the same manifest report identically.
func readManifest(path string, includeDev bool) ([]dependencySpec, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var doc struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}

	var out []dependencySpec
	for name, spec := range doc.Dependencies {
		out = append(out, dependencySpec{name: name, spec: spec})
	}
	if includeDev {
		for name, spec := range doc.DevDependencies {
			out = append(out, dependencySpec{name: name, spec: spec, isDev: true})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, nil
}
