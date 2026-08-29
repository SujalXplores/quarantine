package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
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

type cooldownNote struct {
	name      string
	newest    string
	published time.Time
}

func cmdAudit(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stdout)
	var c common
	c.bind(fs)
	dev := fs.Bool("dev", true, "include devDependencies of the root manifest")
	positional, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(positional) > 1 {
		return fmt.Errorf("audit takes at most one directory, got %d", len(positional))
	}
	dir := "."
	if len(positional) == 1 {
		dir = positional[0]
	}

	s, err := c.open()
	if err != nil {
		return err
	}
	defer s.close()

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
	if s.upstream != "" {
		if src, err := s.source(30 * time.Second); err == nil {
			r.source = src
		}
	}

	t, err := r.resolve(roots)
	if err != nil {
		return err
	}
	return printAudit(stdout, dir, s.upstream, t)
}

type dependencySpec struct {
	name  string
	spec  string
	isDev bool
}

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

// treeResolver walks the dependency graph from cached packuments, using its
// own semver implementation rather than asking npm.
type treeResolver struct {
	ctx    context.Context
	cache  *registry.Cache
	store  *cas.Store
	engine *policy.Engine
	source registry.Source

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

type queued struct {
	dependencySpec
	depth int
	path  []string
}

func (r *treeResolver) resolve(roots []dependencySpec) (*tree, error) {
	t := &tree{}
	for _, d := range roots {
		t.roots = append(t.roots, d.name)
	}

	queue := make([]queued, 0, len(roots))
	for _, d := range roots {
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
			t.unresolved = append(t.unresolved, fmt.Sprintf("%s@%s: %v", item.name, item.spec, err))
			continue
		}
		rng, err := semver.ParseRange(item.spec)
		if err != nil {
			t.unresolved = append(t.unresolved, fmt.Sprintf("%s@%s: %v", item.name, item.spec, err))
			continue
		}
		version, ok := pickVersion(doc, rng)
		if !ok {
			t.unresolved = append(t.unresolved, fmt.Sprintf("%s@%s: no published version satisfies the range", item.name, item.spec))
			continue
		}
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

		v, _ := doc.Version(version)
		deps := make([]string, 0, len(v.Dependencies))
		for name := range v.Dependencies {
			deps = append(deps, name)
		}
		sort.Strings(deps)
		for _, name := range deps {
			queue = append(queue, queued{
				dependencySpec: dependencySpec{name: name, spec: v.Dependencies[name]},
				depth:          item.depth + 1,
				path:           append(append([]string{}, item.path...), name),
			})
		}
	}

	sort.Slice(t.nodes, func(i, j int) bool { return t.nodes[i].key() < t.nodes[j].key() })
	sort.Strings(t.unresolved)
	sort.Slice(t.cooldown, func(i, j int) bool { return t.cooldown[i].name < t.cooldown[j].name })
	return t, nil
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

func printAudit(w io.Writer, dir, upstream string, t *tree) error {
	st := newStyle(w)
	direct, transitive := 0, 0
	for _, n := range t.nodes {
		if n.depth == 1 {
			direct++
			continue
		}
		transitive++
	}

	fmt.Fprintf(w, "%s %s\n", st.bold("quarantine audit"), dir)
	fmt.Fprintf(w, "  upstream %s\n", upstream)
	fmt.Fprintf(w, "  %d packages resolved: %d direct, %d transitive\n", len(t.nodes), direct, transitive)
	if len(t.deepest) > 0 {
		fmt.Fprintf(w, "  deepest path (%d): %s\n", len(t.deepest), strings.Join(t.deepest, " -> "))
	}

	var blocked, flagged []policy.Decision
	for _, n := range t.nodes {
		for _, d := range n.decisions {
			switch d.Action {
			case policy.Block:
				blocked = append(blocked, d)
			case policy.Flag:
				flagged = append(flagged, d)
			}
		}
	}
	policy.SortDecisions(blocked)
	policy.SortDecisions(flagged)

	st.heading(w, "resolved tree")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PACKAGE\tDEPTH\tUNPACKED\tVERDICT\tRULES")
	for _, n := range t.nodes {
		verdict := policy.Worst(n.decisions)
		rules := ruleList(n.decisions)
		size := fmt.Sprintf("%d", n.size)
		if !n.evaluated {
			size += " (packument)"
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\n", n.key(), n.depth, size, st.action(verdict), rules)
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write report: %w", err)
	}

	if len(blocked) > 0 {
		st.heading(w, fmt.Sprintf("blocked (%d)", len(blocked)))
		for _, d := range blocked {
			fmt.Fprintf(w, "%s %s\n", st.red("x"), wrapText(d.Reason, "  ", 96))
			fmt.Fprintln(w)
		}
	}
	if len(flagged) > 0 {
		st.heading(w, fmt.Sprintf("flagged (%d)", len(flagged)))
		for _, d := range flagged {
			fmt.Fprintf(w, "%s %s\n", st.yellow("!"), wrapText(d.Reason, "  ", 96))
			fmt.Fprintln(w)
		}
	}
	if len(t.cooldown) > 0 {
		st.heading(w, fmt.Sprintf("newest version inside the cooldown window (%d)", len(t.cooldown)))
		for _, c := range t.cooldown {
			fmt.Fprintf(w, "  %s@%s published %s\n", c.name, c.newest, c.published.Format(time.RFC3339))
		}
	}
	if len(t.unresolved) > 0 {
		st.heading(w, fmt.Sprintf("not resolved (%d)", len(t.unresolved)))
		for _, u := range t.unresolved {
			fmt.Fprintf(w, "  %s\n", u)
		}
	}

	notEvaluated := 0
	for _, n := range t.nodes {
		if !n.evaluated {
			notEvaluated++
		}
	}
	fmt.Fprintln(w)
	if notEvaluated > 0 {
		fmt.Fprintf(w, "%s\n", st.dim(fmt.Sprintf("%d packages had no tarball in the store or upstream, so install-scripts and trivial did not run on them", notEvaluated)))
	}
	if len(blocked) > 0 {
		fmt.Fprintf(w, "%s %d hard blocks\n", st.red("FAIL"), len(blocked))
		return errBlocked
	}
	fmt.Fprintf(w, "%s no hard blocks\n", st.green("OK"))
	return nil
}

func ruleList(ds []policy.Decision) string {
	var out []string
	for _, d := range ds {
		if d.Action == policy.Pass {
			continue
		}
		out = append(out, string(d.Rule))
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}
