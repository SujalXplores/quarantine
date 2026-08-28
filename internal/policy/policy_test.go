package policy

import (
	"strings"
	"testing"
	"time"

	"quarantine/internal/cas"
	"quarantine/internal/config"
	"quarantine/internal/glob"
	"quarantine/internal/tarball"
)

var fixedNow = time.Date(2025, 5, 1, 12, 0, 0, 0, time.UTC)

func clock() time.Time { return fixedNow }

type fakeHistory struct {
	publishers map[string][]string
	entries    map[string]cas.Entry
}

func (f fakeHistory) Publishers(pkg string) []string { return f.publishers[pkg] }

func (f fakeHistory) Lookup(name, version string) (cas.Entry, bool) {
	e, ok := f.entries[name+"@"+version]
	return e, ok
}

func globs(t *testing.T, list string) glob.Set {
	t.Helper()
	s, err := glob.CompileSet(list)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func find(ds []Decision, rule Rule) (Decision, bool) {
	for _, d := range ds {
		if d.Rule == rule {
			return d, true
		}
	}
	return Decision{}, false
}

func TestCooldown(t *testing.T) {
	cases := []struct {
		name      string
		hours     int
		published time.Time
		want      Action
	}{
		{"published inside the window", 72, fixedNow.Add(-30 * time.Minute), Block},
		{"published just inside the window", 72, fixedNow.Add(-71 * time.Hour), Block},
		{"published exactly at the window", 72, fixedNow.Add(-72 * time.Hour), Pass},
		{"published long ago", 72, fixedNow.Add(-400 * time.Hour), Pass},
		{"rule disabled", 0, fixedNow, Pass},
		{"no timestamp", 72, time.Time{}, Pass},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.CooldownHours = c.hours
			e := New(cfg, fakeHistory{}, clock)
			ds := e.EvaluateVersion(VersionInput{Name: "fresh-pkg", Version: "2.0.1", Published: c.published})
			d, hit := find(ds, RuleCooldown)
			if c.want == Pass {
				if hit {
					t.Fatalf("cooldown fired: %s", d.Reason)
				}
				return
			}
			if !hit {
				t.Fatal("cooldown did not fire")
			}
			if d.Action != c.want {
				t.Errorf("Action = %v, want %v", d.Action, c.want)
			}
			for _, want := range []string{"fresh-pkg@2.0.1", "rule cooldown", "cooldown_hours", "allow = fresh-pkg"} {
				if !strings.Contains(d.Reason, want) {
					t.Errorf("reason %q does not mention %q", d.Reason, want)
				}
			}
		})
	}
}

func TestNewPublisher(t *testing.T) {
	history := fakeHistory{publishers: map[string][]string{"safe-pkg": {"safe-maintainer"}}}
	cases := []struct {
		name      string
		mode      config.Mode
		pkg       string
		publisher string
		want      Action
	}{
		{"unseen publisher flags", config.ModeFlag, "safe-pkg", "someone-new", Flag},
		{"unseen publisher blocks", config.ModeBlock, "safe-pkg", "someone-new", Block},
		{"known publisher passes", config.ModeFlag, "safe-pkg", "safe-maintainer", Pass},
		{"rule off", config.ModeOff, "safe-pkg", "someone-new", Pass},
		{"no history for this package", config.ModeFlag, "unseen-pkg", "anyone", Pass},
		{"no publisher recorded", config.ModeFlag, "safe-pkg", "", Pass},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.CooldownHours = 0
			cfg.NewPublisher = c.mode
			e := New(cfg, history, clock)
			ds := e.EvaluateVersion(VersionInput{Name: c.pkg, Version: "2.0.0", Publisher: c.publisher})
			d, hit := find(ds, RuleNewPublisher)
			if c.want == Pass {
				if hit {
					t.Fatalf("new-publisher fired: %s", d.Reason)
				}
				return
			}
			if !hit {
				t.Fatal("new-publisher did not fire")
			}
			if d.Action != c.want {
				t.Errorf("Action = %v, want %v", d.Action, c.want)
			}
			if !strings.Contains(d.Reason, "safe-maintainer") {
				t.Errorf("reason does not name the previously seen publisher: %q", d.Reason)
			}
		})
	}
}

func TestDenyAndAllow(t *testing.T) {
	cfg := config.Default()
	cfg.CooldownHours = 0
	cfg.Deny = globs(t, "evil-*")
	e := New(cfg, fakeHistory{}, clock)

	ds := e.EvaluateVersion(VersionInput{Name: "evil-pkg", Version: "1.0.0"})
	d, hit := find(ds, RuleDeny)
	if !hit || d.Action != Block {
		t.Fatalf("deny did not block: %+v", ds)
	}
	if !strings.Contains(d.Reason, `"evil-*"`) {
		t.Errorf("reason does not name the pattern: %q", d.Reason)
	}

	cfg.Allow = globs(t, "evil-pkg")
	e = New(cfg, fakeHistory{}, clock)
	ds = e.EvaluateVersion(VersionInput{Name: "evil-pkg", Version: "1.0.0"})
	if len(ds) != 1 || ds[0].Rule != RuleAllow || ds[0].Action != Pass {
		t.Fatalf("allow did not win over deny: %+v", ds)
	}
}

func TestAllowSuppressesCooldownButNotIntegrity(t *testing.T) {
	cfg := config.Default()
	cfg.Allow = globs(t, "fresh-*")
	e := New(cfg, fakeHistory{}, clock)

	ds := e.EvaluateVersion(VersionInput{Name: "fresh-pkg", Version: "2.0.1", Published: fixedNow})
	if Worst(ds) != Pass {
		t.Fatalf("allow listed package was still blocked: %+v", ds)
	}

	info := tarball.Info{Scripts: map[string]string{"postinstall": "node evil.js"}, UnpackedSize: 10}
	tds := e.EvaluateTarball(TarballInput{
		Name: "fresh-pkg", Version: "2.0.1",
		Digest: "aa", Expected: "bb", Info: info,
	})
	if len(tds) != 1 || tds[0].Rule != RuleIntegrity {
		t.Fatalf("allow should suppress everything except integrity, got %+v", tds)
	}
	if tds[0].Action != Block {
		t.Errorf("integrity Action = %v, want Block", tds[0].Action)
	}
}

func TestInstallScripts(t *testing.T) {
	cases := []struct {
		name    string
		mode    config.Mode
		scripts map[string]string
		want    Action
	}{
		{"postinstall blocks", config.ModeBlock, map[string]string{"postinstall": "node ./install.js"}, Block},
		{"preinstall blocks", config.ModeBlock, map[string]string{"preinstall": "sh -c x"}, Block},
		{"install blocks", config.ModeBlock, map[string]string{"install": "node-gyp rebuild"}, Block},
		{"flag mode", config.ModeFlag, map[string]string{"postinstall": "x"}, Flag},
		{"rule off", config.ModeOff, map[string]string{"postinstall": "x"}, Pass},
		{"other scripts ignored", config.ModeBlock, map[string]string{"test": "jest", "build": "tsc"}, Pass},
		{"no scripts", config.ModeBlock, nil, Pass},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.TrivialBytes = 0
			cfg.InstallScripts = c.mode
			e := New(cfg, fakeHistory{}, clock)
			ds := e.EvaluateTarball(TarballInput{
				Name: "evil-pkg", Version: "1.0.0",
				Info: tarball.Info{Scripts: c.scripts, UnpackedSize: 5000},
			})
			d, hit := find(ds, RuleInstallScripts)
			if c.want == Pass {
				if hit {
					t.Fatalf("install-scripts fired: %s", d.Reason)
				}
				return
			}
			if !hit {
				t.Fatal("install-scripts did not fire")
			}
			if d.Action != c.want {
				t.Errorf("Action = %v, want %v", d.Action, c.want)
			}
			for _, want := range []string{"evil-pkg@1.0.0", "rule install-scripts", "install_scripts = off", "allow = evil-pkg"} {
				if !strings.Contains(d.Reason, want) {
					t.Errorf("reason %q does not mention %q", d.Reason, want)
				}
			}
		})
	}
}

func TestTrivial(t *testing.T) {
	cases := []struct {
		name      string
		threshold int64
		size      int64
		want      Action
	}{
		{"below threshold", 1024, 40, Flag},
		{"at threshold", 1024, 1024, Pass},
		{"above threshold", 1024, 5000, Pass},
		{"rule off", 0, 40, Pass},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.InstallScripts = config.ModeOff
			cfg.TrivialBytes = c.threshold
			e := New(cfg, fakeHistory{}, clock)
			ds := e.EvaluateTarball(TarballInput{
				Name: "tiny-pkg", Version: "1.0.0",
				Info: tarball.Info{UnpackedSize: c.size},
			})
			d, hit := find(ds, RuleTrivial)
			if c.want == Pass {
				if hit {
					t.Fatalf("trivial fired: %s", d.Reason)
				}
				return
			}
			if !hit || d.Action != Flag {
				t.Fatalf("trivial = %+v, want Flag", ds)
			}
			if !strings.Contains(d.Reason, "40 bytes") || !strings.Contains(d.Reason, "trivial_bytes") {
				t.Errorf("reason = %q", d.Reason)
			}
		})
	}
}

func TestIntegrityAgainstPackument(t *testing.T) {
	want := cas.Digest([]byte("the published bytes"))
	got := cas.Digest([]byte("different bytes"))
	e := New(config.Default(), fakeHistory{}, clock)

	ds := e.EvaluateTarball(TarballInput{Name: "swapped-pkg", Version: "1.0.0", Digest: got, Expected: want})
	d, hit := find(ds, RuleIntegrity)
	if !hit || d.Action != Block {
		t.Fatalf("integrity did not block: %+v", ds)
	}
	if !strings.Contains(d.Reason, "cannot be turned off") {
		t.Errorf("reason = %q", d.Reason)
	}

	ds = e.EvaluateTarball(TarballInput{Name: "swapped-pkg", Version: "1.0.0", Digest: want, Expected: want})
	if _, hit := find(ds, RuleIntegrity); hit {
		t.Error("integrity fired on a matching digest")
	}

	ds = e.EvaluateTarball(TarballInput{Name: "swapped-pkg", Version: "1.0.0", Digest: got, Expected: ""})
	if _, hit := find(ds, RuleIntegrity); hit {
		t.Error("integrity fired with no expected digest and no history")
	}
}

func TestIntegrityAgainstCachedDigest(t *testing.T) {
	first := cas.Digest([]byte("first"))
	second := cas.Digest([]byte("second"))
	history := fakeHistory{entries: map[string]cas.Entry{
		"swapped-pkg@1.0.0": {Name: "swapped-pkg", Version: "1.0.0", Digest: first},
	}}
	e := New(config.Default(), history, clock)

	ds := e.EvaluateTarball(TarballInput{Name: "swapped-pkg", Version: "1.0.0", Digest: second})
	d, hit := find(ds, RuleIntegrity)
	if !hit || d.Action != Block {
		t.Fatalf("integrity did not block a changed cached digest: %+v", ds)
	}
	if !strings.Contains(d.Reason, "immutable") {
		t.Errorf("reason = %q", d.Reason)
	}

	ds = e.EvaluateTarball(TarballInput{Name: "swapped-pkg", Version: "1.0.0", Digest: first})
	if _, hit := find(ds, RuleIntegrity); hit {
		t.Error("integrity fired when the cached digest still matches")
	}
}

func TestWorstAndBlocking(t *testing.T) {
	ds := []Decision{
		{Rule: RuleTrivial, Action: Flag},
		{Rule: RuleCooldown, Action: Block},
		{Rule: RuleAllow, Action: Pass},
	}
	if got := Worst(ds); got != Block {
		t.Errorf("Worst = %v, want Block", got)
	}
	if got := Blocking(ds); len(got) != 1 || got[0].Rule != RuleCooldown {
		t.Errorf("Blocking = %+v", got)
	}
	if got := Worst(nil); got != Pass {
		t.Errorf("Worst(nil) = %v, want Pass", got)
	}
	if got := Worst([]Decision{{Action: Flag}}); got != Flag {
		t.Errorf("Worst = %v, want Flag", got)
	}
}

func TestReasonsAndSort(t *testing.T) {
	ds := []Decision{
		{Package: "b", Version: "1.0.0", Rule: RuleTrivial, Reason: "second"},
		{Package: "a", Version: "2.0.0", Rule: RuleCooldown, Reason: "first"},
		{Package: "a", Version: "1.0.0", Rule: RuleTrivial, Reason: "zeroth"},
	}
	SortDecisions(ds)
	if ds[0].Package != "a" || ds[0].Version != "1.0.0" || ds[2].Package != "b" {
		t.Errorf("SortDecisions = %+v", ds)
	}
	if got := Reasons(ds); got != "zeroth\nfirst\nsecond" {
		t.Errorf("Reasons = %q", got)
	}
}

func TestActionString(t *testing.T) {
	for action, want := range map[Action]string{Pass: "allowed", Flag: "flagged", Block: "blocked"} {
		if got := action.String(); got != want {
			t.Errorf("Action(%d).String() = %q, want %q", action, got, want)
		}
	}
}

func TestHumanDuration(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{30 * time.Second, "30s"},
		{30 * time.Minute, "30m"},
		{90 * time.Minute, "1h30m"},
		{2 * time.Hour, "2h"},
		{25 * time.Hour, "1d1h"},
		{48 * time.Hour, "2d"},
		{-30 * time.Minute, "30m"},
	}
	for _, c := range cases {
		if got := humanDuration(c.d); got != c.want {
			t.Errorf("humanDuration(%v) = %q, want %q", c.d, got, c.want)
		}
	}
}

func TestEngineDefaultsClockToNow(t *testing.T) {
	e := New(config.Default(), fakeHistory{}, nil)
	if time.Since(e.Now()) > time.Minute {
		t.Error("Now did not fall back to the wall clock")
	}
	if e.Config().CooldownHours != 72 {
		t.Errorf("Config = %+v", e.Config())
	}
}
