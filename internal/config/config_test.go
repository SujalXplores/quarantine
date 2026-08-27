package config

import (
	"errors"
	"strings"
	"testing"
)

func TestParseFull(t *testing.T) {
	src := strings.Join([]string{
		"# leading comment",
		"",
		"registry = https://registry.npmjs.org/",
		"   cooldown_hours=24   ",
		"install_scripts = block   # inline comment",
		"new_publisher = off",
		"trivial_bytes = 40",
		"deny = evil-*, @bad/**",
		"allow = @myorg/*",
	}, "\n")
	cfg, err := Parse("test.conf", src)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Registry != "https://registry.npmjs.org" {
		t.Errorf("Registry = %q", cfg.Registry)
	}
	if cfg.CooldownHours != 24 {
		t.Errorf("CooldownHours = %d", cfg.CooldownHours)
	}
	if cfg.InstallScripts != ModeBlock {
		t.Errorf("InstallScripts = %v", cfg.InstallScripts)
	}
	if cfg.NewPublisher != ModeOff {
		t.Errorf("NewPublisher = %v", cfg.NewPublisher)
	}
	if cfg.TrivialBytes != 40 {
		t.Errorf("TrivialBytes = %d", cfg.TrivialBytes)
	}
	if _, ok := cfg.Deny.Match("evil-pkg"); !ok {
		t.Error("deny did not match evil-pkg")
	}
	if _, ok := cfg.Allow.Match("@myorg/ui"); !ok {
		t.Error("allow did not match @myorg/ui")
	}
}

func TestParseDefaultsSurviveEmptyFile(t *testing.T) {
	cfg, err := Parse("test.conf", "# nothing but a comment\n\n   \n")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := Default()
	if cfg.CooldownHours != want.CooldownHours || cfg.InstallScripts != want.InstallScripts {
		t.Errorf("defaults not preserved: %+v", cfg)
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		wantLine int
		wantCol  int
		wantSub  string
	}{
		{"unknown key", "cooldown_hours = 1\nnope = 2\n", 2, 1, `unknown key "nope"`},
		{"unknown key indented", "  nope = 2\n", 1, 3, `unknown key "nope"`},
		{"duplicate", "deny = a\ndeny = b\n", 2, 1, "duplicate key"},
		{"no equals", "registry\n", 1, 1, "found no '='"},
		{"missing key", " = value\n", 1, 1, "missing key"},
		{"empty value", "registry =   \n", 1, 11, "empty value"},
		{"bad number", "cooldown_hours = soon\n", 1, 18, "not a whole number"},
		{"negative number", "trivial_bytes = -5\n", 1, 17, "negative"},
		{"bad mode", "install_scripts = maybe\n", 1, 19, "not one of block, flag, off"},
		{"bad registry", "registry = ftp://example.com\n", 1, 12, "must start with http"},
		{"bad glob", "deny = [unterminated\n", 1, 8, "deny:"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse("test.conf", c.src)
			if err == nil {
				t.Fatal("Parse = nil error, want error")
			}
			var pe *Error
			if !errors.As(err, &pe) {
				t.Fatalf("error %v is not a *Error", err)
			}
			if pe.Line != c.wantLine || pe.Col != c.wantCol {
				t.Errorf("position = %d:%d, want %d:%d (%v)", pe.Line, pe.Col, c.wantLine, c.wantCol, pe)
			}
			if !strings.Contains(pe.Msg, c.wantSub) {
				t.Errorf("message %q does not contain %q", pe.Msg, c.wantSub)
			}
		})
	}
}

func TestStripCommentKeepsHashInsideValue(t *testing.T) {
	cfg, err := Parse("test.conf", "deny = ev#il-*\n")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := cfg.Deny.String(); got != "ev#il-*" {
		t.Errorf("Deny = %q, want ev#il-*", got)
	}
}

func TestLoadMissingFileUsesDefaults(t *testing.T) {
	cfg, found, err := Load(t.TempDir() + "/absent.conf")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if found {
		t.Error("found = true for a missing file")
	}
	if cfg.CooldownHours != Default().CooldownHours {
		t.Error("defaults not returned")
	}
}

func TestModeString(t *testing.T) {
	for mode, want := range map[Mode]string{ModeOff: "off", ModeFlag: "flag", ModeBlock: "block"} {
		if got := mode.String(); got != want {
			t.Errorf("Mode(%d).String() = %q, want %q", mode, got, want)
		}
	}
}

func TestCRLFTolerated(t *testing.T) {
	cfg, err := Parse("test.conf", "cooldown_hours = 5\r\ntrivial_bytes = 7\r\n")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.CooldownHours != 5 || cfg.TrivialBytes != 7 {
		t.Errorf("got %+v", cfg)
	}
}
