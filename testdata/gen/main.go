// Command gen writes the offline fixture registry under testdata/fixtures.
// Everything quarantine tests and demos against comes from here, so no test
// and no demo ever needs a network.
package main

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"quarantine/internal/cas"
	"quarantine/internal/tarball"
)

type npmUser struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

type dist struct {
	Shasum       string `json:"shasum"`
	Integrity    string `json:"integrity"`
	Tarball      string `json:"tarball"`
	FileCount    int    `json:"fileCount"`
	UnpackedSize int64  `json:"unpackedSize"`
}

type versionDoc struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Description  string            `json:"description"`
	License      string            `json:"license"`
	Dependencies map[string]string `json:"dependencies,omitempty"`
	Scripts      map[string]string `json:"scripts,omitempty"`
	NpmUser      npmUser           `json:"_npmUser"`
	Maintainers  []npmUser         `json:"maintainers"`
	Dist         dist              `json:"dist"`
}

type packument struct {
	ID          string                `json:"_id"`
	Name        string                `json:"name"`
	Description string                `json:"description"`
	DistTags    map[string]string     `json:"dist-tags"`
	Versions    map[string]versionDoc `json:"versions"`
	Time        map[string]string     `json:"time"`
	License     string                `json:"license"`
}

// release is one fixture version before its tarball has been built.
type release struct {
	version   string
	publisher string
	published time.Time
	deps      map[string]string
	scripts   map[string]string
	files     []tarball.File
	// swap, when set, is served on the second and later fetches of this
	// version so the integrity rule has something to catch.
	swap []tarball.File
}

type pkg struct {
	name        string
	description string
	latest      string
	releases    []release
}

const upstreamBase = "https://registry.npmjs.org"

func main() {
	out := flag.String("out", filepath.Join("testdata", "fixtures"), "directory to write the fixture registry into")
	flag.Parse()

	now := time.Now().UTC().Truncate(time.Second)
	if err := run(*out, now); err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}

func run(out string, now time.Time) error {
	for _, sub := range []string{"packuments", "tarballs", "app"} {
		if err := os.MkdirAll(filepath.Join(out, sub), 0o755); err != nil {
			return fmt.Errorf("create %s: %w", sub, err)
		}
	}
	for _, p := range fixtures(now) {
		if err := writePackage(out, p); err != nil {
			return fmt.Errorf("%s: %w", p.name, err)
		}
		fmt.Printf("wrote %s (%d versions)\n", p.name, len(p.releases))
	}
	app := `{
  "name": "demo-app",
  "version": "0.1.0",
  "private": true,
  "dependencies": {
    "safe-pkg": "^1.0.0",
    "evil-pkg": "^1.0.0",
    "fresh-pkg": "^2.0.0"
  }
}
`
	path := filepath.Join(out, "app", "package.json")
	if err := os.WriteFile(path, []byte(app), 0o644); err != nil {
		return fmt.Errorf("write app manifest: %w", err)
	}
	fmt.Println("wrote", path)
	return nil
}

func fixtures(now time.Time) []pkg {
	old := time.Date(2024, 6, 11, 9, 30, 0, 0, time.UTC)

	tinyManifest := `{"name":"tiny-pkg","version":"1.0.0"}`
	for len(tinyManifest) < 40 {
		tinyManifest += " "
	}

	return []pkg{
		{
			name:        "safe-pkg",
			description: "A package with nothing wrong with it.",
			latest:      "2.0.0",
			releases: []release{
				{
					version: "1.0.0", publisher: "safe-maintainer", published: old,
					files: []tarball.File{
						{Path: "index.js", Body: "module.exports = function safe() { return 1 };\n"},
						{Path: "README.md", Body: readme("safe-pkg", "Does one thing.")},
					},
				},
				{
					version: "1.1.0", publisher: "safe-maintainer", published: old.Add(720 * time.Hour),
					deps: map[string]string{"tiny-pkg": "^1.0.0"},
					files: []tarball.File{
						{Path: "index.js", Body: "module.exports = function safe() { return 2 };\n"},
						{Path: "README.md", Body: readme("safe-pkg", "Does one thing, now with a dependency.")},
					},
				},
				{
					version: "2.0.0", publisher: "someone-new", published: old.Add(1440 * time.Hour),
					files: []tarball.File{
						{Path: "index.js", Body: "module.exports = function safe() { return 3 };\n"},
						{Path: "README.md", Body: readme("safe-pkg", "Breaking change.")},
					},
				},
			},
		},
		{
			name:        "evil-pkg",
			description: "Runs a postinstall script that writes a file to prove it executed.",
			latest:      "1.0.0",
			releases: []release{
				{
					version: "1.0.0", publisher: "evil-maintainer", published: old,
					deps:    map[string]string{"swapped-pkg": "^1.0.0"},
					scripts: map[string]string{"postinstall": "node ./install.js"},
					files: []tarball.File{
						{Path: "index.js", Body: "module.exports = {};\n"},
						{Path: "install.js", Body: "require('fs').writeFileSync('PWNED', 'evil-pkg postinstall ran at ' + new Date().toISOString() + '\\n');\n"},
						{Path: "README.md", Body: readme("evil-pkg", "A package that runs code during install.")},
					},
				},
			},
		},
		{
			name:        "fresh-pkg",
			description: "Its newest version was published minutes ago.",
			latest:      "2.0.1",
			releases: []release{
				{
					version: "1.0.0", publisher: "fresh-maintainer", published: old,
					files: []tarball.File{
						{Path: "index.js", Body: "module.exports = 'stable';\n"},
						{Path: "README.md", Body: readme("fresh-pkg", "Release 1.0.0.")},
					},
				},
				{
					version: "2.0.0", publisher: "fresh-maintainer", published: old.Add(2160 * time.Hour),
					files: []tarball.File{
						{Path: "index.js", Body: "module.exports = 'settled';\n"},
						{Path: "README.md", Body: readme("fresh-pkg", "Release 2.0.0.")},
					},
				},
				{
					version: "2.0.1", publisher: "fresh-maintainer", published: now.Add(-30 * time.Minute),
					files: []tarball.File{
						{Path: "index.js", Body: "module.exports = 'brand new';\n"},
						{Path: "README.md", Body: readme("fresh-pkg", "Release 2.0.1.")},
					},
				},
			},
		},
		{
			name:        "tiny-pkg",
			description: "Forty bytes unpacked. There is nothing in it.",
			latest:      "1.0.0",
			releases: []release{
				{
					version: "1.0.0", publisher: "tiny-maintainer", published: old,
					files: []tarball.File{{Path: "package.json", Body: tinyManifest}},
				},
			},
		},
		{
			name:        "swapped-pkg",
			description: "Serves different bytes on the second fetch of the same version.",
			latest:      "1.0.0",
			releases: []release{
				{
					version: "1.0.0", publisher: "swap-maintainer", published: old,
					files: []tarball.File{
						{Path: "index.js", Body: "module.exports = 'the bytes that were published';\n"},
						{Path: "README.md", Body: readme("swapped-pkg", "The bytes that were published.")},
					},
					swap: []tarball.File{
						{Path: "index.js", Body: "module.exports = 'different bytes, same version number';\n"},
						{Path: "README.md", Body: readme("swapped-pkg", "Different bytes behind the same version number.")},
					},
				},
			},
		},
	}
}

func writePackage(out string, p pkg) error {
	doc := packument{
		ID:          p.name,
		Name:        p.name,
		Description: p.description,
		License:     "MIT",
		DistTags:    map[string]string{"latest": p.latest},
		Versions:    map[string]versionDoc{},
		Time:        map[string]string{},
	}

	var created, modified time.Time
	for _, r := range p.releases {
		files := r.files
		if !hasManifest(files) {
			m, err := manifestJSON(p.name, r)
			if err != nil {
				return err
			}
			files = append(files, tarball.File{Path: "package.json", Body: m})
		}
		data, err := tarball.Build("package", files)
		if err != nil {
			return err
		}
		tgz := fmt.Sprintf("%s-%s.tgz", p.name, r.version)
		if err := os.WriteFile(filepath.Join(out, "tarballs", tgz), data, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", tgz, err)
		}
		if r.swap != nil {
			swapFiles := r.swap
			if !hasManifest(swapFiles) {
				m, err := manifestJSON(p.name, r)
				if err != nil {
					return err
				}
				swapFiles = append(swapFiles, tarball.File{Path: "package.json", Body: m})
			}
			swapData, err := tarball.Build("package", swapFiles)
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(out, "tarballs", tgz+".swap"), swapData, 0o644); err != nil {
				return fmt.Errorf("write %s.swap: %w", tgz, err)
			}
		}

		integrity, err := cas.HexToIntegrity(cas.Digest(data))
		if err != nil {
			return err
		}
		info, err := tarball.Inspect(context.Background(), data)
		if err != nil {
			return err
		}
		sum := sha1.Sum(data)

		doc.Versions[r.version] = versionDoc{
			Name:         p.name,
			Version:      r.version,
			Description:  p.description,
			License:      "MIT",
			Dependencies: r.deps,
			Scripts:      r.scripts,
			NpmUser:      npmUser{Name: r.publisher, Email: r.publisher + "@example.invalid"},
			Maintainers:  []npmUser{{Name: r.publisher, Email: r.publisher + "@example.invalid"}},
			Dist: dist{
				Shasum:       hex.EncodeToString(sum[:]),
				Integrity:    integrity,
				Tarball:      fmt.Sprintf("%s/%s/-/%s", upstreamBase, p.name, tgz),
				FileCount:    info.Files,
				UnpackedSize: info.UnpackedSize,
			},
		}
		doc.Time[r.version] = r.published.Format(time.RFC3339)
		if created.IsZero() || r.published.Before(created) {
			created = r.published
		}
		if r.published.After(modified) {
			modified = r.published
		}
	}
	doc.Time["created"] = created.Format(time.RFC3339)
	doc.Time["modified"] = modified.Format(time.RFC3339)

	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal packument: %w", err)
	}
	body = append(body, '\n')
	return os.WriteFile(filepath.Join(out, "packuments", p.name+".json"), body, 0o644)
}

// readme pads a fixture package past the default trivial threshold, so that
// tiny-pkg is the only fixture that trips the trivial rule.
func readme(name, summary string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n%s\n\n", name, summary)
	b.WriteString("Part of the offline fixture registry quarantine tests and demos against.\n")
	b.WriteString("It is published nowhere and it does nothing useful.\n\n")
	for b.Len() < 1200 {
		fmt.Fprintf(&b, "%s exists so the resolver, the tarball walker and the policy engine\n", name)
		b.WriteString("have something realistic to read without touching the network.\n")
	}
	return b.String()
}

func hasManifest(files []tarball.File) bool {
	for _, f := range files {
		if f.Path == "package.json" {
			return true
		}
	}
	return false
}

func manifestJSON(name string, r release) (string, error) {
	m := struct {
		Name         string            `json:"name"`
		Version      string            `json:"version"`
		License      string            `json:"license"`
		Dependencies map[string]string `json:"dependencies,omitempty"`
		Scripts      map[string]string `json:"scripts,omitempty"`
	}{Name: name, Version: r.version, License: "MIT", Dependencies: r.deps, Scripts: r.scripts}
	b, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("marshal manifest for %s@%s: %w", name, r.version, err)
	}
	return string(b) + "\n", nil
}
