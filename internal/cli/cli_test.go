package cli

import (
	"bytes"
	"flag"
	"strings"
	"testing"
)

// The three exit codes are an interface CI depends on: a blocked package must
// be distinguishable from quarantine itself failing.
func TestRunExitCodes(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		want     int
		inStdout string
		inStderr string
	}{
		{"no arguments prints usage", nil, exitError, "", "usage: quarantine"},
		{"help goes to stdout", []string{"help"}, exitOK, "usage: quarantine", ""},
		{"-h is help", []string{"-h"}, exitOK, "usage: quarantine", ""},
		{"--help is help", []string{"--help"}, exitOK, "usage: quarantine", ""},
		{"unknown command names itself", []string{"frobnicate"}, exitError, "", `unknown command "frobnicate"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := Run(tt.args, &stdout, &stderr); got != tt.want {
				t.Errorf("Run(%q) = %d, want %d", tt.args, got, tt.want)
			}
			if tt.inStdout != "" && !strings.Contains(stdout.String(), tt.inStdout) {
				t.Errorf("stdout missing %q, got:\n%s", tt.inStdout, stdout.String())
			}
			if tt.inStderr != "" && !strings.Contains(stderr.String(), tt.inStderr) {
				t.Errorf("stderr missing %q, got:\n%s", tt.inStderr, stderr.String())
			}
		})
	}
}

// verify against an empty store is the cheapest command that exercises the
// whole path: flags, configuration, opening the store, reporting.
func TestRunVerifyOnEmptyStore(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"verify", "-cache", t.TempDir(), "-config", "does-not-exist.conf"},
		&stdout, &stderr)

	if code != exitOK {
		t.Fatalf("verify on an empty store = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if !strings.Contains(stdout.String(), "0 blobs") {
		t.Errorf("expected an empty store report, got:\n%s", stdout.String())
	}
}

func TestSplitSpec(t *testing.T) {
	tests := []struct {
		spec    string
		name    string
		version string
		ok      bool
	}{
		{"evil-pkg@1.0.0", "evil-pkg", "1.0.0", true},
		{"@myorg/pkg@1.0.0", "@myorg/pkg", "1.0.0", true},
		{"pkg@1.0.0-beta.1", "pkg", "1.0.0-beta.1", true},
		{"no-version", "", "", false},
		{"@scope/only", "", "", false},
		{"@1.0.0", "", "", false},
		{"pkg@", "", "", false},
		{"", "", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.spec, func(t *testing.T) {
			name, version, ok := splitSpec(tt.spec)
			if ok != tt.ok || name != tt.name || version != tt.version {
				t.Errorf("splitSpec(%q) = (%q, %q, %v), want (%q, %q, %v)",
					tt.spec, name, version, ok, tt.name, tt.version, tt.ok)
			}
		})
	}
}

// Flags must be accepted before, between or after positional operands, so
// "audit ./app -upstream dir" and "audit -upstream dir ./app" agree.
func TestParseArgsAcceptsFlagsInAnyPosition(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"flags first", []string{"-upstream", "fixtures", "./app"}},
		{"flags last", []string{"./app", "-upstream", "fixtures"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := flag.NewFlagSet("audit", flag.ContinueOnError)
			fs.SetOutput(&bytes.Buffer{})
			var b baseFlags
			b.bind(fs)

			positional, err := parseArgs(fs, tt.args)
			if err != nil {
				t.Fatalf("parseArgs(%q): %v", tt.args, err)
			}
			if len(positional) != 1 || positional[0] != "./app" {
				t.Errorf("positional = %q, want [./app]", positional)
			}
			if b.upstream != "fixtures" {
				t.Errorf("upstream = %q, want %q", b.upstream, "fixtures")
			}
		})
	}
}

func TestShortDigest(t *testing.T) {
	long := strings.Repeat("a", 64)
	if got := short(long); got != strings.Repeat("a", 24)+"..." {
		t.Errorf("short(64 chars) = %q", got)
	}
	if got := short("abc"); got != "abc" {
		t.Errorf("short(%q) = %q, want it unchanged", "abc", got)
	}
}
