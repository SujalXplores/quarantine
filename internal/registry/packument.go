// Package registry models npm packuments, fetches them from an upstream
// source, and rewrites them so every tarball URL points back at the proxy.
package registry

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"quarantine/internal/semver"
)

// TarballPrefix is the proxy path every rewritten dist.tarball points at.
const TarballPrefix = "/-/tarball/"

// Version is the subset of a packument version document that policy needs.
type Version struct {
	Name         string
	Version      string
	Tarball      string
	Integrity    string
	Shasum       string
	Publisher    string
	UnpackedSize int64
	Dependencies map[string]string
}

// Packument is an upstream package document. The raw decoded form is kept so
// unknown fields survive the round trip back to npm.
type Packument struct {
	doc map[string]any
}

// Parse decodes a packument. It requires versions to be an object, which is
// the one shape the rest of the package depends on.
func Parse(b []byte) (*Packument, error) {
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("registry: parse packument: %w", err)
	}
	if _, ok := doc["versions"].(map[string]any); !ok {
		return nil, fmt.Errorf("registry: packument has no versions object")
	}
	return &Packument{doc: doc}, nil
}

// Name returns the package name the document declares.
func (p *Packument) Name() string {
	s, _ := p.doc["name"].(string)
	return s
}

func (p *Packument) versions() map[string]any {
	m, _ := p.doc["versions"].(map[string]any)
	return m
}

func (p *Packument) times() map[string]any {
	m, _ := p.doc["time"].(map[string]any)
	return m
}

// Versions returns every version string in the document, ordered by semver
// precedence. Versions that do not parse sort last, lexically.
func (p *Packument) Versions() []string {
	raw := p.versions()
	out := make([]string, 0, len(raw))
	for v := range raw {
		out = append(out, v)
	}
	sortVersions(out)
	return out
}

func sortVersions(vs []string) {
	parsed := make(map[string]semver.Version, len(vs))
	for _, v := range vs {
		if pv, err := semver.Parse(v); err == nil {
			parsed[v] = pv
		}
	}
	sort.Slice(vs, func(i, j int) bool {
		a, aok := parsed[vs[i]]
		b, bok := parsed[vs[j]]
		switch {
		case aok && bok:
			return semver.Compare(a, b) < 0
		case aok:
			return true
		case bok:
			return false
		}
		return vs[i] < vs[j]
	})
}

// Version returns the modelled version document for v.
func (p *Packument) Version(v string) (Version, bool) {
	raw, ok := p.versions()[v].(map[string]any)
	if !ok {
		return Version{}, false
	}
	out := Version{Name: p.Name(), Version: v}
	if s, ok := raw["name"].(string); ok && s != "" {
		out.Name = s
	}
	if user, ok := raw["_npmUser"].(map[string]any); ok {
		out.Publisher, _ = user["name"].(string)
	}
	if d, ok := raw["dist"].(map[string]any); ok {
		out.Tarball, _ = d["tarball"].(string)
		out.Integrity, _ = d["integrity"].(string)
		out.Shasum, _ = d["shasum"].(string)
		if n, ok := d["unpackedSize"].(float64); ok {
			out.UnpackedSize = int64(n)
		}
	}
	if deps, ok := raw["dependencies"].(map[string]any); ok {
		out.Dependencies = make(map[string]string, len(deps))
		for name, spec := range deps {
			if s, ok := spec.(string); ok {
				out.Dependencies[name] = s
			}
		}
	}
	return out, true
}

// PublishTime returns the timestamp the time map records for v.
func (p *Packument) PublishTime(v string) (time.Time, bool) {
	s, ok := p.times()[v].(string)
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// DistTags returns the dist-tags map.
func (p *Packument) DistTags() map[string]string {
	raw, _ := p.doc["dist-tags"].(map[string]any)
	out := make(map[string]string, len(raw))
	for tag, v := range raw {
		if s, ok := v.(string); ok {
			out[tag] = s
		}
	}
	return out
}

// Delete removes a version from both the versions and time maps, so npm's own
// resolver never sees that the version existed.
func (p *Packument) Delete(v string) {
	delete(p.versions(), v)
	delete(p.times(), v)
}

// RewriteTarballs points every dist.tarball at base and returns how many it
// changed. Without this npm fetches tarballs straight from upstream and the
// proxy enforces nothing.
func (p *Packument) RewriteTarballs(base string) int {
	base = strings.TrimRight(base, "/")
	name := p.Name()
	n := 0
	for version, raw := range p.versions() {
		doc, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		d, ok := doc["dist"].(map[string]any)
		if !ok {
			d = map[string]any{}
			doc["dist"] = d
		}
		d["tarball"] = TarballURL(base, name, version)
		n++
	}
	return n
}

// TarballURL builds the proxy URL for one name and version.
func TarballURL(base, name, version string) string {
	return strings.TrimRight(base, "/") + TarballPrefix + url.PathEscape(name) + "/" + url.PathEscape(version)
}

// ParseTarballPath splits an escaped proxy tarball path back into a name and
// version.
func ParseTarballPath(escapedPath string) (name, version string, ok bool) {
	rest, found := strings.CutPrefix(escapedPath, TarballPrefix)
	if !found {
		return "", "", false
	}
	rawName, rawVersion, found := strings.Cut(rest, "/")
	if !found || rawName == "" || rawVersion == "" || strings.Contains(rawVersion, "/") {
		return "", "", false
	}
	name, err := url.PathUnescape(rawName)
	if err != nil {
		return "", "", false
	}
	version, err = url.PathUnescape(rawVersion)
	if err != nil {
		return "", "", false
	}
	return name, version, true
}

// TagFix records a dist-tag that was moved or dropped because the version it
// pointed at was removed.
type TagFix struct {
	Tag  string
	From string
	To   string
}

// FixDistTags repoints tags whose target no longer exists at the newest
// surviving version, and drops the tag when nothing survives.
func (p *Packument) FixDistTags() []TagFix {
	raw, ok := p.doc["dist-tags"].(map[string]any)
	if !ok {
		return nil
	}
	surviving := p.Versions()
	newest := ""
	for i := len(surviving) - 1; i >= 0; i-- {
		if v, err := semver.Parse(surviving[i]); err == nil && !v.IsPrerelease() {
			newest = surviving[i]
			break
		}
	}
	if newest == "" && len(surviving) > 0 {
		newest = surviving[len(surviving)-1]
	}

	var fixes []TagFix
	tags := make([]string, 0, len(raw))
	for tag := range raw {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	for _, tag := range tags {
		target, _ := raw[tag].(string)
		if _, still := p.versions()[target]; still {
			continue
		}
		if newest == "" {
			delete(raw, tag)
			fixes = append(fixes, TagFix{Tag: tag, From: target})
			continue
		}
		raw[tag] = newest
		fixes = append(fixes, TagFix{Tag: tag, From: target, To: newest})
	}
	return fixes
}

// Encode renders the document back to JSON.
func (p *Packument) Encode() ([]byte, error) {
	b, err := json.Marshal(p.doc)
	if err != nil {
		return nil, fmt.Errorf("registry: encode packument: %w", err)
	}
	return b, nil
}
