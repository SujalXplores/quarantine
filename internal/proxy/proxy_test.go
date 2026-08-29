package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"quarantine/internal/cas"
	"quarantine/internal/config"
	"quarantine/internal/glob"
	"quarantine/internal/policy"
	"quarantine/internal/registry"
	"quarantine/internal/tarball"
)

var testNow = time.Date(2025, 5, 1, 12, 0, 0, 0, time.UTC)

type harness struct {
	t       *testing.T
	server  *httptest.Server
	store   *cas.Store
	fixture string
}

// fixtureRegistry writes a minimal offline registry into dir.
type fixturePkg struct {
	name      string
	version   string
	publisher string
	published time.Time
	scripts   map[string]string
	files     []tarball.File
	swap      []tarball.File
}

func writeFixtures(t *testing.T, dir string, pkgs []fixturePkg) {
	t.Helper()
	for _, sub := range []string{"packuments", "tarballs"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	byName := map[string][]fixturePkg{}
	var order []string
	for _, p := range pkgs {
		if _, seen := byName[p.name]; !seen {
			order = append(order, p.name)
		}
		byName[p.name] = append(byName[p.name], p)
	}
	for _, name := range order {
		versions := map[string]any{}
		times := map[string]any{}
		latest := ""
		for _, p := range byName[name] {
			files := p.files
			if len(files) == 0 {
				files = []tarball.File{{Path: "index.js", Body: "module.exports = '" + p.name + "';\n"}}
			}
			manifest := map[string]any{"name": p.name, "version": p.version}
			if p.scripts != nil {
				manifest["scripts"] = p.scripts
			}
			mb, err := json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, tarball.File{Path: "package.json", Body: string(mb)})
			data, err := tarball.Build("package", files)
			if err != nil {
				t.Fatal(err)
			}
			short := name
			if i := strings.LastIndexByte(short, '/'); i >= 0 {
				short = short[i+1:]
			}
			base := filepath.Join(dir, "tarballs", fmt.Sprintf("%s-%s.tgz", short, p.version))
			if err := os.WriteFile(base, data, 0o644); err != nil {
				t.Fatal(err)
			}
			if p.swap != nil {
				swapFiles := append(append([]tarball.File{}, p.swap...), tarball.File{Path: "package.json", Body: string(mb)})
				swapData, err := tarball.Build("package", swapFiles)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(base+".swap", swapData, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			integrity, err := cas.HexToIntegrity(cas.Digest(data))
			if err != nil {
				t.Fatal(err)
			}
			versions[p.version] = map[string]any{
				"name":     p.name,
				"version":  p.version,
				"_npmUser": map[string]any{"name": p.publisher},
				"dist": map[string]any{
					"tarball":   "https://registry.npmjs.org/" + name + "/-/" + short + "-" + p.version + ".tgz",
					"integrity": integrity,
				},
			}
			times[p.version] = p.published.Format(time.RFC3339)
			latest = p.version
		}
		doc := map[string]any{
			"name":      name,
			"dist-tags": map[string]any{"latest": latest},
			"versions":  versions,
			"time":      times,
		}
		body, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "packuments", escapeName(name)+".json")
		if err := os.WriteFile(path, body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func escapeName(name string) string { return strings.ReplaceAll(name, "/", "%2F") }

func newHarness(t *testing.T, cfg config.Config, pkgs []fixturePkg) *harness {
	t.Helper()
	fixture := t.TempDir()
	writeFixtures(t, fixture, pkgs)
	return newHarnessWithSource(t, cfg, fixture, nil)
}

func newHarnessWithSource(t *testing.T, cfg config.Config, fixture string, override registry.Source) *harness {
	t.Helper()
	cacheDir := t.TempDir()
	store, err := cas.Open(filepath.Join(cacheDir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })

	pcache, err := registry.NewCache(filepath.Join(cacheDir, "packuments"))
	if err != nil {
		t.Fatal(err)
	}
	journal, err := OpenJournal(filepath.Join(cacheDir, "decisions.log"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { journal.Close() })

	var source registry.Source = override
	if source == nil {
		source, err = registry.NewDirSource(fixture)
		if err != nil {
			t.Fatal(err)
		}
	}
	h, err := New(Options{
		Store:   store,
		Source:  source,
		Cache:   pcache,
		Engine:  policy.New(cfg, store, func() time.Time { return testNow }),
		Journal: journal,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &harness{t: t, server: srv, store: store, fixture: fixture}
}

func (h *harness) get(path string) (*http.Response, string) {
	h.t.Helper()
	resp, err := http.Get(h.server.URL + path)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp, string(body)
}

func (h *harness) packument(path string) map[string]any {
	h.t.Helper()
	resp, body := h.get(path)
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("GET %s = %d: %s", path, resp.StatusCode, body)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		h.t.Fatalf("packument is not JSON: %v", err)
	}
	return doc
}

func versionsOf(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	v, ok := doc["versions"].(map[string]any)
	if !ok {
		t.Fatalf("no versions object in %v", doc)
	}
	return v
}

func testConfig() config.Config {
	cfg := config.Default()
	cfg.TrivialBytes = 0
	return cfg
}

var oldEnough = testNow.Add(-30 * 24 * time.Hour)

func TestPackumentRewritesEveryTarballURL(t *testing.T) {
	h := newHarness(t, testConfig(), []fixturePkg{
		{name: "safe-pkg", version: "1.0.0", publisher: "m", published: oldEnough},
		{name: "safe-pkg", version: "1.1.0", publisher: "m", published: oldEnough},
	})
	resp, body := h.get("/safe-pkg")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %s", resp.StatusCode, body)
	}
	if strings.Contains(body, "registry.npmjs.org") {
		t.Fatal("an upstream tarball URL survived, npm would bypass the proxy")
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	for version, raw := range versionsOf(t, doc) {
		dist := raw.(map[string]any)["dist"].(map[string]any)
		want := h.server.URL + "/-/tarball/safe-pkg/" + version
		if got := dist["tarball"]; got != want {
			t.Errorf("tarball for %s = %v, want %s", version, got, want)
		}
	}
}

func TestPackumentDeletesCooldownVersionsAndDemotesLatest(t *testing.T) {
	h := newHarness(t, testConfig(), []fixturePkg{
		{name: "fresh-pkg", version: "1.0.0", publisher: "m", published: oldEnough},
		{name: "fresh-pkg", version: "2.0.1", publisher: "m", published: testNow.Add(-30 * time.Minute)},
	})
	resp, body := h.get("/fresh-pkg")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Quarantine-Removed-Versions"); got != "1" {
		t.Errorf("removed header = %q, want 1", got)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	versions := versionsOf(t, doc)
	if _, still := versions["2.0.1"]; still {
		t.Error("the version inside the cooldown window survived the filter")
	}
	if _, ok := versions["1.0.0"]; !ok {
		t.Error("the settled version was removed")
	}
	times := doc["time"].(map[string]any)
	if _, still := times["2.0.1"]; still {
		t.Error("the time entry for the removed version survived")
	}
	tags := doc["dist-tags"].(map[string]any)
	if tags["latest"] != "1.0.0" {
		t.Errorf("latest = %v, want 1.0.0", tags["latest"])
	}
}

func TestTarballWithInstallScriptIsBlocked(t *testing.T) {
	h := newHarness(t, testConfig(), []fixturePkg{{
		name: "evil-pkg", version: "1.0.0", publisher: "m", published: oldEnough,
		scripts: map[string]string{"postinstall": "node ./install.js"},
		files:   []tarball.File{{Path: "install.js", Body: "require('fs').writeFileSync('PWNED','x')\n"}},
	}})
	resp, body := h.get("/-/tarball/evil-pkg/1.0.0")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q, want text/plain", ct)
	}
	if got := resp.Header.Get("X-Quarantine-Rule"); got != "install-scripts" {
		t.Errorf("X-Quarantine-Rule = %q", got)
	}
	for _, want := range []string{"rule install-scripts", "postinstall", "evil-pkg@1.0.0", "install_scripts = off"} {
		if !strings.Contains(body, want) {
			t.Errorf("body does not mention %q:\n%s", want, body)
		}
	}
	if strings.HasPrefix(strings.TrimSpace(body), "{") {
		t.Error("the denial body is JSON, it should be plain text")
	}
	rep, err := h.store.Verify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Blobs != 0 {
		t.Errorf("a blocked tarball was written to the store: %d blobs", rep.Blobs)
	}
}

func TestTarballPassesAndIsStored(t *testing.T) {
	h := newHarness(t, testConfig(), []fixturePkg{
		{name: "safe-pkg", version: "1.0.0", publisher: "safe-maintainer", published: oldEnough},
	})
	resp, body := h.get("/-/tarball/safe-pkg/1.0.0")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/octet-stream" {
		t.Errorf("Content-Type = %q", ct)
	}
	info, err := tarball.Inspect(context.Background(), []byte(body))
	if err != nil {
		t.Fatalf("served bytes are not a tarball: %v", err)
	}
	if info.Name != "safe-pkg" {
		t.Errorf("served %s", info.Name)
	}
	entry, ok := h.store.Lookup("safe-pkg", "1.0.0")
	if !ok {
		t.Fatal("the store did not record the version")
	}
	if entry.Digest != cas.Digest([]byte(body)) {
		t.Error("recorded digest does not match the served bytes")
	}
	if entry.Publisher != "safe-maintainer" {
		t.Errorf("Publisher = %q", entry.Publisher)
	}

	resp2, body2 := h.get("/-/tarball/safe-pkg/1.0.0")
	if resp2.StatusCode != http.StatusOK || body2 != body {
		t.Error("the second fetch did not serve the same cached bytes")
	}
}

func TestTarballRequestCannotBypassThePackumentFilter(t *testing.T) {
	h := newHarness(t, testConfig(), []fixturePkg{
		{name: "fresh-pkg", version: "2.0.1", publisher: "m", published: testNow.Add(-30 * time.Minute)},
	})
	resp, body := h.get("/-/tarball/fresh-pkg/2.0.1")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a hand written tarball request walked around the filter: %d", resp.StatusCode)
	}
	if !strings.Contains(body, "rule cooldown") {
		t.Errorf("body = %s", body)
	}
}

func TestIntegrityMismatchOnRepublish(t *testing.T) {
	h := newHarness(t, testConfig(), []fixturePkg{{
		name: "swapped-pkg", version: "1.0.0", publisher: "m", published: oldEnough,
		files: []tarball.File{{Path: "index.js", Body: "the published bytes\n"}},
		swap:  []tarball.File{{Path: "index.js", Body: "different bytes entirely\n"}},
	}})

	resp, _ := h.get("/-/tarball/swapped-pkg/1.0.0")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first fetch = %d", resp.StatusCode)
	}
	entry, ok := h.store.Lookup("swapped-pkg", "1.0.0")
	if !ok {
		t.Fatal("first fetch was not recorded")
	}

	// Drop the blob but keep the index entry, which is what a cleared cache on
	// a machine that has installed this version before looks like.
	blob := filepath.Join(h.store.Root(), "blobs", entry.Digest[0:2], entry.Digest[2:4], entry.Digest)
	if err := os.Remove(blob); err != nil {
		t.Fatal(err)
	}

	resp, body := h.get("/-/tarball/swapped-pkg/1.0.0")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("second fetch = %d, want 403: %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "rule integrity") {
		t.Errorf("body = %s", body)
	}
	if !strings.Contains(body, "cannot be turned off") {
		t.Errorf("body does not say the rule is not disableable:\n%s", body)
	}
}

func TestAllowListStillEnforcesIntegrity(t *testing.T) {
	cfg := testConfig()
	set, err := glob.CompileSet("swapped-pkg")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Allow = set
	h := newHarness(t, cfg, []fixturePkg{{
		name: "swapped-pkg", version: "1.0.0", publisher: "m", published: oldEnough,
		files: []tarball.File{{Path: "index.js", Body: "published\n"}},
		swap:  []tarball.File{{Path: "index.js", Body: "swapped\n"}},
	}})
	if resp, _ := h.get("/-/tarball/swapped-pkg/1.0.0"); resp.StatusCode != http.StatusOK {
		t.Fatalf("first fetch = %d", resp.StatusCode)
	}
	entry, _ := h.store.Lookup("swapped-pkg", "1.0.0")
	blob := filepath.Join(h.store.Root(), "blobs", entry.Digest[0:2], entry.Digest[2:4], entry.Digest)
	if err := os.Remove(blob); err != nil {
		t.Fatal(err)
	}
	resp, body := h.get("/-/tarball/swapped-pkg/1.0.0")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("an allow listed package skipped integrity: %d", resp.StatusCode)
	}
	if !strings.Contains(body, "rule integrity") {
		t.Errorf("body = %s", body)
	}
}

func TestAllowListSuppressesInstallScripts(t *testing.T) {
	cfg := testConfig()
	set, err := glob.CompileSet("evil-*")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Allow = set
	h := newHarness(t, cfg, []fixturePkg{{
		name: "evil-pkg", version: "1.0.0", publisher: "m", published: oldEnough,
		scripts: map[string]string{"postinstall": "node ./install.js"},
	}})
	if resp, body := h.get("/-/tarball/evil-pkg/1.0.0"); resp.StatusCode != http.StatusOK {
		t.Fatalf("allow listed package was blocked: %d %s", resp.StatusCode, body)
	}
}

func TestDenyListBlocksAtThePackument(t *testing.T) {
	cfg := testConfig()
	set, err := glob.CompileSet("evil-*")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Deny = set
	h := newHarness(t, cfg, []fixturePkg{
		{name: "evil-pkg", version: "1.0.0", publisher: "m", published: oldEnough},
	})
	doc := h.packument("/evil-pkg")
	if n := len(versionsOf(t, doc)); n != 0 {
		t.Errorf("denied package kept %d versions", n)
	}
	if tags, ok := doc["dist-tags"].(map[string]any); ok && len(tags) != 0 {
		t.Errorf("dist-tags survived with no versions: %v", tags)
	}
}

func TestScopedPackageRouting(t *testing.T) {
	h := newHarness(t, testConfig(), []fixturePkg{
		{name: "@scope/thing", version: "1.0.0", publisher: "m", published: oldEnough},
	})
	doc := h.packument("/@scope%2Fthing")
	if doc["name"] != "@scope/thing" {
		t.Fatalf("name = %v", doc["name"])
	}
	versions := versionsOf(t, doc)
	dist := versions["1.0.0"].(map[string]any)["dist"].(map[string]any)
	want := h.server.URL + "/-/tarball/@scope%2Fthing/1.0.0"
	if dist["tarball"] != want {
		t.Fatalf("tarball = %v, want %s", dist["tarball"], want)
	}
	resp, body := h.get("/-/tarball/@scope%2Fthing/1.0.0")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("scoped tarball = %d: %s", resp.StatusCode, body)
	}
	if _, ok := h.store.Lookup("@scope/thing", "1.0.0"); !ok {
		t.Error("scoped package was not recorded under its full name")
	}
}

func TestOfflineModeServesFromCacheAndRefusesTheRest(t *testing.T) {
	fixture := t.TempDir()
	writeFixtures(t, fixture, []fixturePkg{
		{name: "safe-pkg", version: "1.0.0", publisher: "m", published: oldEnough},
	})
	cacheDir := t.TempDir()
	store, err := cas.Open(filepath.Join(cacheDir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	pcache, err := registry.NewCache(filepath.Join(cacheDir, "packuments"))
	if err != nil {
		t.Fatal(err)
	}
	journal, err := OpenJournal(filepath.Join(cacheDir, "decisions.log"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	dirSource, err := registry.NewDirSource(fixture)
	if err != nil {
		t.Fatal(err)
	}
	engine := policy.New(testConfig(), store, func() time.Time { return testNow })
	online, err := New(Options{Store: store, Source: dirSource, Cache: pcache, Engine: engine, Journal: journal})
	if err != nil {
		t.Fatal(err)
	}
	warm := httptest.NewServer(online)
	resp, err := http.Get(warm.URL + "/-/tarball/safe-pkg/1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	warmBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("warm up = %d", resp.StatusCode)
	}
	warm.Close()

	offlineHandler, err := New(Options{Store: store, Source: registry.OfflineSource{}, Cache: pcache, Engine: engine, Journal: journal})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(offlineHandler)
	defer srv.Close()

	resp, err = http.Get(srv.URL + "/safe-pkg")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("offline packument from cache = %d, want 200", resp.StatusCode)
	}

	resp, err = http.Get(srv.URL + "/-/tarball/safe-pkg/1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("offline cached tarball = %d, want 200", resp.StatusCode)
	}
	if string(body) != string(warmBody) {
		t.Error("offline mode served different bytes")
	}

	resp, err = http.Get(srv.URL + "/never-fetched")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("offline miss = %d, want 503", resp.StatusCode)
	}
	if !strings.Contains(string(body), "offline mode") {
		t.Errorf("offline miss body = %s", body)
	}
}

func TestRoutingEdges(t *testing.T) {
	h := newHarness(t, testConfig(), []fixturePkg{
		{name: "safe-pkg", version: "1.0.0", publisher: "m", published: oldEnough},
	})
	cases := []struct {
		path   string
		status int
	}{
		{"/", http.StatusOK},
		{"/-/ping", http.StatusOK},
		{"/-/whoami", http.StatusNotFound},
		{"/-/tarball/safe-pkg", http.StatusBadRequest},
		{"/-/tarball/safe-pkg/9.9.9", http.StatusNotFound},
		{"/absent-pkg", http.StatusNotFound},
	}
	for _, c := range cases {
		resp, body := h.get(c.path)
		if resp.StatusCode != c.status {
			t.Errorf("GET %s = %d, want %d: %s", c.path, resp.StatusCode, c.status, body)
		}
	}

	req, err := http.NewRequest(http.MethodPut, h.server.URL+"/safe-pkg", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("PUT = %d, want 405", resp.StatusCode)
	}
}

func TestConcurrentPackumentRequestsCollapse(t *testing.T) {
	fixture := t.TempDir()
	writeFixtures(t, fixture, []fixturePkg{
		{name: "safe-pkg", version: "1.0.0", publisher: "m", published: oldEnough},
	})
	inner, err := registry.NewDirSource(fixture)
	if err != nil {
		t.Fatal(err)
	}
	counting := &countingSource{inner: inner, delay: 20 * time.Millisecond}
	h := newHarnessWithSource(t, testConfig(), fixture, counting)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := http.Get(h.server.URL + "/safe-pkg")
			if err != nil {
				t.Error(err)
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}()
	}
	wg.Wait()
	if got := counting.count(); got >= 16 {
		t.Errorf("upstream packument fetches = %d, the flight group collapsed nothing", got)
	}
}

type countingSource struct {
	inner registry.Source
	delay time.Duration

	mu sync.Mutex
	n  int
}

func (c *countingSource) Describe() string { return c.inner.Describe() }

func (c *countingSource) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

func (c *countingSource) Packument(ctx context.Context, name string) ([]byte, error) {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	time.Sleep(c.delay)
	return c.inner.Packument(ctx, name)
}

func (c *countingSource) Tarball(ctx context.Context, name, version, url string) ([]byte, error) {
	return c.inner.Tarball(ctx, name, version, url)
}

func TestJournalRecordsBlocks(t *testing.T) {
	cacheDir := t.TempDir()
	path := filepath.Join(cacheDir, "decisions.log")
	var echo strings.Builder
	j, err := OpenJournal(path, &echo)
	if err != nil {
		t.Fatal(err)
	}
	j.Record(
		policy.Decision{Rule: policy.RuleCooldown, Action: policy.Block, Package: "fresh-pkg", Version: "2.0.1", Reason: "blocked\nover two lines"},
		policy.Decision{Rule: policy.RuleAllow, Action: policy.Pass, Package: "safe-pkg", Version: "1.0.0", Reason: "not logged"},
	)
	j.Note("a dist-tag was demoted")
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if len(lines) != 2 {
		t.Fatalf("log has %d lines, want 2:\n%s", len(lines), body)
	}
	if !strings.Contains(lines[0], "blocked\tcooldown\tfresh-pkg@2.0.1") {
		t.Errorf("line = %q", lines[0])
	}
	if strings.Contains(string(body), "not logged") {
		t.Error("a passing decision was logged")
	}
	if !strings.Contains(lines[0], "blocked over two lines") {
		t.Errorf("the reason was not collapsed to one line: %q", lines[0])
	}
	if echo.String() != string(body) {
		t.Error("the echo writer did not receive the same lines")
	}
	if err := j.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestNewValidatesOptions(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("New with no options = nil error")
	}
}
