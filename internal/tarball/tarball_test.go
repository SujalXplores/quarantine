package tarball

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"strings"
	"testing"
)

func build(t *testing.T, root string, files []File) []byte {
	t.Helper()
	b, err := Build(root, files)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return b
}

func TestInspectCleanPackage(t *testing.T) {
	data := build(t, "package", []File{
		{"package.json", `{"name":"safe-pkg","version":"1.0.0","scripts":{"test":"node test.js"}}`},
		{"index.js", "module.exports = 1;\n"},
		{"README.md", "hello\n"},
	})
	info, err := Inspect(context.Background(), data)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if info.Name != "safe-pkg" || info.Version != "1.0.0" {
		t.Errorf("manifest = %s@%s", info.Name, info.Version)
	}
	if got := info.InstallScripts(); len(got) != 0 {
		t.Errorf("InstallScripts = %v, want none", got)
	}
	if info.Files != 3 {
		t.Errorf("Files = %d, want 3", info.Files)
	}
	wantSize := int64(len(`{"name":"safe-pkg","version":"1.0.0","scripts":{"test":"node test.js"}}`) +
		len("module.exports = 1;\n") + len("hello\n"))
	if info.UnpackedSize != wantSize {
		t.Errorf("UnpackedSize = %d, want %d", info.UnpackedSize, wantSize)
	}
	if info.ManifestPath != "package/package.json" {
		t.Errorf("ManifestPath = %q", info.ManifestPath)
	}
}

func TestInspectFindsInstallScripts(t *testing.T) {
	cases := []struct {
		name    string
		scripts string
		want    []string
	}{
		{"none", `{"test":"jest"}`, nil},
		{"postinstall", `{"postinstall":"node steal.js"}`, []string{"postinstall"}},
		{"preinstall", `{"preinstall":"curl x | sh"}`, []string{"preinstall"}},
		{"install", `{"install":"node-gyp rebuild"}`, []string{"install"}},
		{"all three", `{"preinstall":"a","install":"b","postinstall":"c"}`, []string{"preinstall", "install", "postinstall"}},
		{"empty body ignored", `{"postinstall":"   "}`, nil},
		{"mixed", `{"test":"jest","postinstall":"c","build":"tsc"}`, []string{"postinstall"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			data := build(t, "package", []File{
				{"package.json", `{"name":"p","version":"1.0.0","scripts":` + c.scripts + `}`},
			})
			info, err := Inspect(context.Background(), data)
			if err != nil {
				t.Fatalf("Inspect: %v", err)
			}
			got := info.InstallScripts()
			if len(got) != len(c.want) {
				t.Fatalf("InstallScripts = %v, want %v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Fatalf("InstallScripts = %v, want %v", got, c.want)
				}
			}
		})
	}
}

func TestInspectNoScriptsKey(t *testing.T) {
	data := build(t, "package", []File{{"package.json", `{"name":"p","version":"1.0.0"}`}})
	info, err := Inspect(context.Background(), data)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if info.Scripts == nil {
		t.Error("Scripts is nil, want an empty map")
	}
	if got := info.ScriptBody("postinstall"); got != "" {
		t.Errorf("ScriptBody = %q", got)
	}
}

func TestInspectNonPackageRoot(t *testing.T) {
	data := build(t, "some-other-root", []File{
		{"package.json", `{"name":"p","version":"1.0.0","scripts":{"install":"x"}}`},
	})
	info, err := Inspect(context.Background(), data)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if info.ManifestPath != "some-other-root/package.json" {
		t.Errorf("ManifestPath = %q", info.ManifestPath)
	}
}

func TestInspectIgnoresNestedManifests(t *testing.T) {
	data := build(t, "package", []File{
		{"package.json", `{"name":"outer","version":"1.0.0"}`},
		{"node_modules/inner/package.json", `{"name":"inner","version":"9.9.9","scripts":{"postinstall":"x"}}`},
	})
	info, err := Inspect(context.Background(), data)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if info.Name != "outer" {
		t.Errorf("Name = %q, want outer", info.Name)
	}
	if len(info.InstallScripts()) != 0 {
		t.Errorf("nested manifest leaked scripts: %v", info.InstallScripts())
	}
}

func TestInspectErrors(t *testing.T) {
	ctx := context.Background()

	if _, err := Inspect(ctx, []byte("not gzip at all")); err == nil {
		t.Error("Inspect = nil error for non gzip input")
	}

	empty := build(t, "package", []File{{"README.md", "no manifest here"}})
	if _, err := Inspect(ctx, empty); !errors.Is(err, ErrNoManifest) {
		t.Errorf("Inspect = %v, want ErrNoManifest", err)
	}

	bad := build(t, "package", []File{{"package.json", "{not json"}})
	if _, err := Inspect(ctx, bad); err == nil {
		t.Error("Inspect = nil error for an unparsable manifest")
	}

	var truncated bytes.Buffer
	zw := gzip.NewWriter(&truncated)
	zw.Write([]byte("this is not a tar stream at all, just noise"))
	zw.Close()
	if _, err := Inspect(ctx, truncated.Bytes()); err == nil {
		t.Error("Inspect = nil error for gzip that is not a tar")
	}
}

func TestInspectHonoursCancellation(t *testing.T) {
	data := build(t, "package", []File{{"package.json", `{"name":"p","version":"1.0.0"}`}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Inspect(ctx, data); !errors.Is(err, context.Canceled) {
		t.Errorf("Inspect = %v, want context.Canceled", err)
	}
}

func TestInspectSkipsDirectoryEntries(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{Name: "package/", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	body := `{"name":"p","version":"1.0.0"}`
	if err := tw.WriteHeader(&tar.Header{Name: "package/package.json", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte(body))
	tw.Close()
	zw.Close()

	info, err := Inspect(context.Background(), buf.Bytes())
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if info.UnpackedSize != int64(len(body)) {
		t.Errorf("UnpackedSize = %d, want %d", info.UnpackedSize, len(body))
	}
	if info.Files != 2 {
		t.Errorf("Files = %d, want 2", info.Files)
	}
}

func TestScriptSummary(t *testing.T) {
	info := Info{Scripts: map[string]string{
		"postinstall": "node    ./install.js\n  --force",
		"preinstall":  strings.Repeat("x", 200),
	}}
	got := info.ScriptSummary()
	if !strings.HasPrefix(got, "preinstall: ") {
		t.Errorf("summary = %q, want npm order", got)
	}
	if !strings.Contains(got, "postinstall: node ./install.js --force") {
		t.Errorf("summary did not collapse whitespace: %q", got)
	}
	if !strings.Contains(got, "...") {
		t.Errorf("summary did not elide a long body: %q", got)
	}
}

func TestBuildIsDeterministic(t *testing.T) {
	files := []File{{"b.js", "b"}, {"package.json", `{"name":"p","version":"1.0.0"}`}, {"a.js", "a"}}
	first := build(t, "package", files)
	shuffled := []File{files[1], files[2], files[0]}
	second := build(t, "package", shuffled)
	if !bytes.Equal(first, second) {
		t.Error("Build is not deterministic across input order")
	}
}
