package registry

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sample = `{
  "name": "demo",
  "dist-tags": {"latest": "2.0.0", "next": "3.0.0-rc.1", "legacy": "1.0.0"},
  "versions": {
    "1.0.0": {
      "name": "demo", "version": "1.0.0",
      "_npmUser": {"name": "maintainer", "email": "m@example.invalid"},
      "dependencies": {"left-pad": "^1.0.0"},
      "dist": {
        "tarball": "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz",
        "integrity": "sha512-abc",
        "shasum": "deadbeef",
        "unpackedSize": 4096
      }
    },
    "2.0.0": {
      "name": "demo", "version": "2.0.0",
      "_npmUser": {"name": "someone-new"},
      "dist": {"tarball": "https://registry.npmjs.org/demo/-/demo-2.0.0.tgz", "integrity": "sha512-def"}
    },
    "3.0.0-rc.1": {
      "name": "demo", "version": "3.0.0-rc.1",
      "dist": {"tarball": "https://registry.npmjs.org/demo/-/demo-3.0.0-rc.1.tgz"}
    }
  },
  "time": {
    "created": "2024-01-01T00:00:00Z",
    "1.0.0": "2024-01-01T00:00:00Z",
    "2.0.0": "2024-06-01T12:30:00Z",
    "3.0.0-rc.1": "2024-07-01T00:00:00Z"
  }
}`

func parse(t *testing.T, src string) *Packument {
	t.Helper()
	p, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

func TestParseRejectsMalformed(t *testing.T) {
	for _, src := range []string{"", "not json", "{}", `{"versions": []}`, `{"versions": "nope"}`} {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("Parse(%q) = nil error, want error", src)
		}
	}
}

func TestVersionsSortedBySemver(t *testing.T) {
	p := parse(t, sample)
	got := p.Versions()
	want := []string{"1.0.0", "2.0.0", "3.0.0-rc.1"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Versions = %v, want %v", got, want)
		}
	}
}

func TestVersionsUnparsableSortLast(t *testing.T) {
	p := parse(t, `{"name":"x","versions":{"2.0.0":{},"not-a-version":{},"1.0.0":{}}}`)
	got := p.Versions()
	if got[2] != "not-a-version" {
		t.Errorf("Versions = %v, want the unparsable version last", got)
	}
}

func TestVersionModel(t *testing.T) {
	p := parse(t, sample)
	v, ok := p.Version("1.0.0")
	if !ok {
		t.Fatal("Version = false")
	}
	if v.Name != "demo" || v.Version != "1.0.0" {
		t.Errorf("identity = %s@%s", v.Name, v.Version)
	}
	if v.Publisher != "maintainer" {
		t.Errorf("Publisher = %q", v.Publisher)
	}
	if v.Integrity != "sha512-abc" || v.Shasum != "deadbeef" {
		t.Errorf("dist = %+v", v)
	}
	if v.UnpackedSize != 4096 {
		t.Errorf("UnpackedSize = %d", v.UnpackedSize)
	}
	if v.Dependencies["left-pad"] != "^1.0.0" {
		t.Errorf("Dependencies = %v", v.Dependencies)
	}
	if _, ok := p.Version("9.9.9"); ok {
		t.Error("Version(9.9.9) = true")
	}
}

func TestPublishTime(t *testing.T) {
	p := parse(t, sample)
	got, ok := p.PublishTime("2.0.0")
	if !ok {
		t.Fatal("PublishTime = false")
	}
	want := time.Date(2024, 6, 1, 12, 30, 0, 0, time.UTC)
	if !got.Equal(want) {
		t.Errorf("PublishTime = %v, want %v", got, want)
	}
	if _, ok := p.PublishTime("missing"); ok {
		t.Error("PublishTime(missing) = true")
	}
	bad := parse(t, `{"name":"x","versions":{"1.0.0":{}},"time":{"1.0.0":"yesterday"}}`)
	if _, ok := bad.PublishTime("1.0.0"); ok {
		t.Error("PublishTime accepted an unparsable timestamp")
	}
}

func TestDeleteRemovesFromVersionsAndTime(t *testing.T) {
	p := parse(t, sample)
	p.Delete("2.0.0")
	if _, ok := p.Version("2.0.0"); ok {
		t.Error("version survived Delete")
	}
	if _, ok := p.PublishTime("2.0.0"); ok {
		t.Error("time entry survived Delete")
	}
	body, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	var round map[string]any
	if err := json.Unmarshal(body, &round); err != nil {
		t.Fatal(err)
	}
	versions := round["versions"].(map[string]any)
	if _, ok := versions["2.0.0"]; ok {
		t.Error("encoded document still contains the deleted version")
	}
	if len(versions) != 2 {
		t.Errorf("encoded versions = %d, want 2", len(versions))
	}
}

func TestRewriteTarballs(t *testing.T) {
	p := parse(t, sample)
	n := p.RewriteTarballs("http://localhost:4873/")
	if n != 3 {
		t.Errorf("RewriteTarballs = %d, want 3", n)
	}
	v, _ := p.Version("1.0.0")
	want := "http://localhost:4873/-/tarball/demo/1.0.0"
	if v.Tarball != want {
		t.Errorf("Tarball = %q, want %q", v.Tarball, want)
	}
	body, _ := p.Encode()
	if strings.Contains(string(body), "registry.npmjs.org") {
		t.Error("an upstream tarball URL survived the rewrite")
	}
}

func TestRewriteTarballsAddsMissingDist(t *testing.T) {
	p := parse(t, `{"name":"demo","versions":{"1.0.0":{"name":"demo","version":"1.0.0"}}}`)
	if n := p.RewriteTarballs("http://localhost:4873"); n != 1 {
		t.Fatalf("RewriteTarballs = %d, want 1", n)
	}
	v, _ := p.Version("1.0.0")
	if v.Tarball != "http://localhost:4873/-/tarball/demo/1.0.0" {
		t.Errorf("Tarball = %q", v.Tarball)
	}
}

func TestTarballURLRoundTrip(t *testing.T) {
	cases := [][2]string{
		{"demo", "1.0.0"},
		{"@scope/name", "2.3.4"},
		{"@scope/name", "1.0.0-rc.1+build"},
	}
	for _, c := range cases {
		full := TarballURL("http://localhost:4873", c[0], c[1])
		path := strings.TrimPrefix(full, "http://localhost:4873")
		name, version, ok := ParseTarballPath(path)
		if !ok {
			t.Fatalf("ParseTarballPath(%q) = false", path)
		}
		if name != c[0] || version != c[1] {
			t.Errorf("round trip = %s@%s, want %s@%s", name, version, c[0], c[1])
		}
	}
}

func TestParseTarballPathRejects(t *testing.T) {
	for _, path := range []string{
		"/demo",
		"/-/tarball/",
		"/-/tarball/demo",
		"/-/tarball/demo/1.0.0/extra",
		"/-/tarball//1.0.0",
		"/-/tarball/%zz/1.0.0",
	} {
		if name, version, ok := ParseTarballPath(path); ok {
			t.Errorf("ParseTarballPath(%q) = %s@%s, want false", path, name, version)
		}
	}
}

func TestFixDistTagsDemotesToNewestSurvivor(t *testing.T) {
	p := parse(t, sample)
	p.Delete("2.0.0")
	fixes := p.FixDistTags()
	if len(fixes) != 1 {
		t.Fatalf("fixes = %+v, want one", fixes)
	}
	if fixes[0].Tag != "latest" || fixes[0].From != "2.0.0" || fixes[0].To != "1.0.0" {
		t.Errorf("fix = %+v", fixes[0])
	}
	if got := p.DistTags()["latest"]; got != "1.0.0" {
		t.Errorf("latest = %q, want 1.0.0", got)
	}
	if got := p.DistTags()["legacy"]; got != "1.0.0" {
		t.Errorf("legacy tag was disturbed: %q", got)
	}
}

func TestFixDistTagsPrefersReleaseOverPrerelease(t *testing.T) {
	p := parse(t, sample)
	p.Delete("2.0.0")
	p.Delete("3.0.0-rc.1")
	p.FixDistTags()
	if got := p.DistTags()["next"]; got != "1.0.0" {
		t.Errorf("next = %q, want 1.0.0", got)
	}
}

func TestFixDistTagsFallsBackToPrereleaseWhenOnlyOneLeft(t *testing.T) {
	p := parse(t, sample)
	p.Delete("1.0.0")
	p.Delete("2.0.0")
	p.FixDistTags()
	if got := p.DistTags()["latest"]; got != "3.0.0-rc.1" {
		t.Errorf("latest = %q, want 3.0.0-rc.1", got)
	}
}

func TestFixDistTagsDropsTagWhenNothingSurvives(t *testing.T) {
	p := parse(t, sample)
	for _, v := range []string{"1.0.0", "2.0.0", "3.0.0-rc.1"} {
		p.Delete(v)
	}
	fixes := p.FixDistTags()
	if len(fixes) != 3 {
		t.Fatalf("fixes = %+v, want three", fixes)
	}
	if n := len(p.DistTags()); n != 0 {
		t.Errorf("dist-tags = %d entries, want 0", n)
	}
	for _, f := range fixes {
		if f.To != "" {
			t.Errorf("fix %+v should have no target", f)
		}
	}
}

func TestDirSource(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "packuments"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "tarballs"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(rel, body string) {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join("packuments", "demo.json"), sample)
	write(filepath.Join("packuments", "@scope%2Fname.json"), sample)
	write(filepath.Join("tarballs", "demo-1.0.0.tgz"), "first bytes")
	write(filepath.Join("tarballs", "demo-1.0.0.tgz.swap"), "second bytes")

	src, err := NewDirSource(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if _, err := src.Packument(ctx, "demo"); err != nil {
		t.Fatalf("Packument: %v", err)
	}
	if _, err := src.Packument(ctx, "@scope/name"); err != nil {
		t.Fatalf("scoped Packument: %v", err)
	}
	if _, err := src.Packument(ctx, "absent"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Packument(absent) = %v, want ErrNotFound", err)
	}

	first, err := src.Tarball(ctx, "demo", "1.0.0", "")
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != "first bytes" {
		t.Errorf("first fetch = %q", first)
	}
	second, err := src.Tarball(ctx, "demo", "1.0.0", "")
	if err != nil {
		t.Fatal(err)
	}
	if string(second) != "second bytes" {
		t.Errorf("second fetch = %q, want the swapped bytes", second)
	}
	if _, err := src.Tarball(ctx, "demo", "9.9.9", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("Tarball(9.9.9) = %v, want ErrNotFound", err)
	}
	if !strings.Contains(src.Describe(), root) {
		t.Errorf("Describe = %q", src.Describe())
	}
}

func TestNewDirSourceRejectsNonDirectory(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDirSource(file); err == nil {
		t.Error("NewDirSource on a file = nil error")
	}
	if _, err := NewDirSource(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Error("NewDirSource on a missing path = nil error")
	}
}

func TestNewSourcePicksImplementation(t *testing.T) {
	s, err := NewSource("https://registry.npmjs.org", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.(*HTTPSource); !ok {
		t.Errorf("NewSource(https) = %T, want *HTTPSource", s)
	}
	d, err := NewSource(t.TempDir(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.(*DirSource); !ok {
		t.Errorf("NewSource(dir) = %T, want *DirSource", d)
	}
}

func TestOfflineSource(t *testing.T) {
	var s Source = OfflineSource{}
	ctx := context.Background()
	if _, err := s.Packument(ctx, "demo"); !errors.Is(err, ErrOffline) {
		t.Errorf("Packument = %v, want ErrOffline", err)
	}
	if _, err := s.Tarball(ctx, "demo", "1.0.0", ""); !errors.Is(err, ErrOffline) {
		t.Errorf("Tarball = %v, want ErrOffline", err)
	}
	if s.Describe() == "" {
		t.Error("Describe is empty")
	}
}

func TestDirSourceHonoursCancellation(t *testing.T) {
	src, err := NewDirSource(filepath.Join("..", "..", "testdata", "fixtures"))
	if err != nil {
		t.Skipf("fixtures not generated: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := src.Packument(ctx, "safe-pkg"); !errors.Is(err, context.Canceled) {
		t.Errorf("Packument = %v, want context.Canceled", err)
	}
	if _, err := src.Tarball(ctx, "safe-pkg", "1.0.0", ""); !errors.Is(err, context.Canceled) {
		t.Errorf("Tarball = %v, want context.Canceled", err)
	}
}
