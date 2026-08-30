package cli

import (
	"context"
	"fmt"
	"sort"
	"time"

	"quarantine/internal/cas"
	"quarantine/internal/policy"
	"quarantine/internal/registry"
	"quarantine/internal/semver"
	"quarantine/internal/tarball"
)

// resolved is one package the tree resolver settled on.
type resolved struct {
	name      string
	version   string
	depth     int
	path      []string
	decisions []policy.Decision
	// evaluated reports whether the tarball rules could run, which requires the
	// tarball bytes rather than the packument alone.
	evaluated bool
	size      int64
}

func (r resolved) key() string { return r.name + "@" + r.version }

// tree is the result of resolving a manifest.
type tree struct {
	roots      []string
	nodes      []resolved
	deepest    []string
	unresolved []string
	cooldown   []cooldownNote
}

// cooldownNote records that a package's newest release is too recent to trust,
// even when the version actually resolved is older and fine.
type cooldownNote struct {
	name      string
	newest    string
	published time.Time
}

// treeResolver walks the dependency graph from cached packuments, using this
// repository's own semver implementation rather than asking npm.
type treeResolver struct {
	ctx    context.Context
	cache  *registry.Cache
	store  *cas.Store
	engine *policy.Engine
	source registry.Source

	// docs memoises packuments, including the failures: a name that could not
	// be fetched is stored as nil so it is not retried once per dependent.
	docs map[string]*registry.Packument
}

func (r *treeResolver) doc(name string) (*registry.Packument, error) {
	if doc, ok := r.docs[name]; ok {
		if doc == nil {
			return nil, fmt.Errorf("%s: %w", name, registry.ErrNotFound)
		}
		return doc, nil
	}

	body, err := r.cache.Load(name)
	if err != nil && r.source != nil {
		body, err = r.source.Packument(r.ctx, name)
		if err == nil {
			if saveErr := r.cache.Save(name, body); saveErr != nil {
				return nil, saveErr
			}
		}
	}
	if err != nil {
		r.docs[name] = nil
		return nil, err
	}

	doc, err := registry.Parse(body)
	if err != nil {
		r.docs[name] = nil
		return nil, err
	}
	r.docs[name] = doc
	return doc, nil
}

// queued is one edge of the graph still waiting to be walked.
type queued struct {
	dependencySpec
	depth int
	path  []string
}

// resolve walks breadth first from the root manifest. Anything that cannot be
// resolved is recorded rather than skipped, because a dependency that went
// unchecked is a hole in the report, not an absence of risk.
func (r *treeResolver) resolve(roots []dependencySpec) (*tree, error) {
	t := &tree{}
	queue := make([]queued, 0, len(roots))
	for _, d := range roots {
		t.roots = append(t.roots, d.name)
		queue = append(queue, queued{dependencySpec: d, depth: 1, path: []string{d.name}})
	}

	seen := map[string]bool{}
	cooldownSeen := map[string]bool{}

	for len(queue) > 0 {
		if err := r.ctx.Err(); err != nil {
			return nil, err
		}
		item := queue[0]
		queue = queue[1:]

		doc, err := r.doc(item.name)
		if err != nil {
			t.note(item, err.Error())
			continue
		}
		rng, err := semver.ParseRange(item.spec)
		if err != nil {
			t.note(item, err.Error())
			continue
		}
		version, ok := pickVersion(doc, rng)
		if !ok {
			t.note(item, "no published version satisfies the range")
			continue
		}

		// The cooldown note is per package, not per resolved version: it warns
		// that a newer release exists and is too fresh to trust yet.
		if !cooldownSeen[item.name] {
			cooldownSeen[item.name] = true
			if note, ok := r.cooldownNote(doc, item.name); ok {
				t.cooldown = append(t.cooldown, note)
			}
		}

		key := item.name + "@" + version
		if seen[key] {
			continue
		}
		seen[key] = true

		node := r.evaluate(doc, item, version)
		t.nodes = append(t.nodes, node)
		if len(node.path) > len(t.deepest) {
			t.deepest = node.path
		}

		queue = append(queue, children(doc, version, item)...)
	}

	sort.Slice(t.nodes, func(i, j int) bool { return t.nodes[i].key() < t.nodes[j].key() })
	sort.Strings(t.unresolved)
	sort.Slice(t.cooldown, func(i, j int) bool { return t.cooldown[i].name < t.cooldown[j].name })
	return t, nil
}

// note records why one edge could not be resolved.
func (t *tree) note(item queued, reason string) {
	t.unresolved = append(t.unresolved, fmt.Sprintf("%s@%s: %s", item.name, item.spec, reason))
}

// children queues a resolved version's own dependencies, in a stable order.
func children(doc *registry.Packument, version string, parent queued) []queued {
	v, _ := doc.Version(version)
	names := make([]string, 0, len(v.Dependencies))
	for name := range v.Dependencies {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]queued, 0, len(names))
	for _, name := range names {
		out = append(out, queued{
			dependencySpec: dependencySpec{name: name, spec: v.Dependencies[name]},
			depth:          parent.depth + 1,
			path:           append(append([]string{}, parent.path...), name),
		})
	}
	return out
}

// pickVersion is what npm would choose: the highest published version that
// satisfies the range.
func pickVersion(doc *registry.Packument, rng semver.Range) (string, bool) {
	var candidates []semver.Version
	for _, raw := range doc.Versions() {
		v, err := semver.Parse(raw)
		if err != nil {
			continue
		}
		candidates = append(candidates, v)
	}
	best, ok := semver.MaxSatisfying(candidates, rng)
	if !ok {
		return "", false
	}
	return best.String(), true
}

// cooldownNote reports whether the newest published version of a package is
// still inside the cooldown window.
func (r *treeResolver) cooldownNote(doc *registry.Packument, name string) (cooldownNote, bool) {
	hours := r.engine.Config().CooldownHours
	if hours <= 0 {
		return cooldownNote{}, false
	}
	versions := doc.Versions()
	if len(versions) == 0 {
		return cooldownNote{}, false
	}
	newest := versions[len(versions)-1]
	published, ok := doc.PublishTime(newest)
	if !ok {
		return cooldownNote{}, false
	}
	if r.engine.Now().Sub(published) >= time.Duration(hours)*time.Hour {
		return cooldownNote{}, false
	}
	return cooldownNote{name: name, newest: newest, published: published}, true
}

// evaluate runs the packument rules always, and the tarball rules only when the
// bytes are reachable. A node the tarball rules could not run on is marked, not
// silently reported as clean.
func (r *treeResolver) evaluate(doc *registry.Packument, item queued, version string) resolved {
	v, _ := doc.Version(version)
	published, _ := doc.PublishTime(version)

	node := resolved{
		name:    item.name,
		version: version,
		depth:   item.depth,
		path:    item.path,
		size:    v.UnpackedSize,
	}
	node.decisions = r.engine.EvaluateVersion(policy.VersionInput{
		Name: item.name, Version: version, Publisher: v.Publisher, Published: published,
	})

	data, ok := r.tarballBytes(item.name, version, v.Integrity)
	if !ok {
		return node
	}
	info, err := tarball.Inspect(r.ctx, data)
	if err != nil {
		return node
	}

	node.evaluated = true
	node.size = info.UnpackedSize
	expected := ""
	if hexDigest, err := cas.IntegrityToHex(v.Integrity); err == nil {
		expected = hexDigest
	}
	node.decisions = append(node.decisions, r.engine.EvaluateTarball(policy.TarballInput{
		Name: item.name, Version: version, Digest: cas.Digest(data), Expected: expected, Info: info,
	})...)
	return node
}

// tarballBytes prefers the local store and only reaches upstream when one is
// configured. Audit never writes to the store.
func (r *treeResolver) tarballBytes(name, version, integrity string) ([]byte, bool) {
	if digest, err := cas.IntegrityToHex(integrity); err == nil && r.store.Has(digest) {
		if data, err := r.store.Get(r.ctx, digest); err == nil {
			return data, true
		}
	}
	if r.source == nil {
		return nil, false
	}
	data, err := r.source.Tarball(r.ctx, name, version, "")
	if err != nil {
		return nil, false
	}
	return data, true
}
