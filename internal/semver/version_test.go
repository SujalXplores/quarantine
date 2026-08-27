package semver

import (
	"testing"
)

func mustParse(t *testing.T, s string) Version {
	t.Helper()
	v, err := Parse(s)
	if err != nil {
		t.Fatalf("Parse(%q): %v", s, err)
	}
	return v
}

func TestParseValid(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"0.0.4", "0.0.4"},
		{"1.2.3", "1.2.3"},
		{"10.20.30", "10.20.30"},
		{"1.1.2-prerelease+meta", "1.1.2-prerelease+meta"},
		{"1.1.2+meta", "1.1.2+meta"},
		{"1.0.0-alpha", "1.0.0-alpha"},
		{"1.0.0-beta", "1.0.0-beta"},
		{"1.0.0-alpha.beta", "1.0.0-alpha.beta"},
		{"1.0.0-alpha.1", "1.0.0-alpha.1"},
		{"1.0.0-alpha0.valid", "1.0.0-alpha0.valid"},
		{"1.0.0-rc.1+build.1", "1.0.0-rc.1+build.1"},
		{"2.0.0-rc.1+build.123", "2.0.0-rc.1+build.123"},
		{"1.2.3-beta", "1.2.3-beta"},
		{"1.0.0-0A.is.legal", "1.0.0-0A.is.legal"},
		{"1.0.0-x-y-z.--", "1.0.0-x-y-z.--"},
		{"99999999999999999999.0.0", ""},
		{"v1.2.3", "1.2.3"},
		{"=1.2.3", "1.2.3"},
		{"1.0.0+0.build.1-rc.10000aaa-kk-0.1", "1.0.0+0.build.1-rc.10000aaa-kk-0.1"},
	}
	for _, c := range cases {
		v, err := Parse(c.in)
		if c.want == "" {
			if err == nil {
				t.Errorf("Parse(%q) = %v, want error", c.in, v)
			}
			continue
		}
		if err != nil {
			t.Errorf("Parse(%q): %v", c.in, err)
			continue
		}
		if got := v.String(); got != c.want {
			t.Errorf("Parse(%q).String() = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestParseInvalid(t *testing.T) {
	cases := []string{
		"",
		"1",
		"1.2",
		"1.2.3.4",
		"1.2.3-",
		"1.2.3+",
		"1.2.3-alpha..1",
		"01.2.3",
		"1.02.3",
		"1.2.03",
		"1.2.3-01",
		"a.b.c",
		"1.2.x",
		"-1.2.3",
		"1.2.3 ",
		" 1.2.3",
		"1.2.3-alpha_beta",
		"+justmeta",
		"1.0.0-alpha+",
	}
	for _, in := range cases {
		if v, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) = %v, want error", in, v)
		}
	}
}

func TestParseErrorCarriesOffset(t *testing.T) {
	_, err := Parse("1.02.3")
	pe, ok := err.(*ParseError)
	if !ok {
		t.Fatalf("error %v is not a *ParseError", err)
	}
	if pe.Offset != 2 {
		t.Errorf("Offset = %d, want 2", pe.Offset)
	}
}

func TestComparePrecedence(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"1.0.0", "2.0.0", -1},
		{"2.0.0", "2.1.0", -1},
		{"2.1.0", "2.1.1", -1},
		{"2.1.1", "2.1.0", 1},
		{"1.0.0-alpha", "1.0.0", -1},
		{"1.0.0", "1.0.0-alpha", 1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{"1.0.0-alpha.beta", "1.0.0-beta", -1},
		{"1.0.0-beta", "1.0.0-beta.2", -1},
		{"1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"1.0.0-beta.11", "1.0.0-rc.1", -1},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"1.0.0-1", "1.0.0-alpha", -1},
		{"1.0.0-alpha", "1.0.0-1", 1},
		{"1.0.0+build.1", "1.0.0+build.2", 0},
		{"1.0.0+build.1", "1.0.0", 0},
		{"1.0.0-alpha+a", "1.0.0-alpha+b", 0},
		{"1.0.0-2", "1.0.0-11", -1},
		{"1.0.0-a", "1.0.0-a.b", -1},
	}
	for _, c := range cases {
		a, b := mustParse(t, c.a), mustParse(t, c.b)
		if got := Compare(a, b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := Compare(b, a); got != -c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

// TestSortSpecSection11 is the ordering example printed in the Semantic
// Versioning 2.0.0 specification, section 11.
func TestSortSpecSection11(t *testing.T) {
	ordered := []string{
		"1.0.0-alpha",
		"1.0.0-alpha.1",
		"1.0.0-alpha.beta",
		"1.0.0-beta",
		"1.0.0-beta.2",
		"1.0.0-beta.11",
		"1.0.0-rc.1",
		"1.0.0",
		"2.0.0",
		"2.1.0",
		"2.1.1",
	}
	shuffled := []string{
		"2.1.0", "1.0.0-beta.11", "1.0.0", "1.0.0-alpha.beta", "2.1.1",
		"1.0.0-rc.1", "1.0.0-alpha", "2.0.0", "1.0.0-beta.2", "1.0.0-alpha.1",
		"1.0.0-beta",
	}
	vs := make([]Version, len(shuffled))
	for i, s := range shuffled {
		vs[i] = mustParse(t, s)
	}
	Sort(vs)
	for i, want := range ordered {
		if got := vs[i].String(); got != want {
			t.Errorf("sorted[%d] = %q, want %q", i, got, want)
		}
	}
}

func TestAccessors(t *testing.T) {
	v := mustParse(t, "1.2.3-rc.1+build.7")
	if v.Major != 1 || v.Minor != 2 || v.Patch != 3 {
		t.Errorf("components = %d.%d.%d", v.Major, v.Minor, v.Patch)
	}
	if got := v.Prerelease(); got != "rc.1" {
		t.Errorf("Prerelease = %q", got)
	}
	if got := v.Build(); got != "build.7" {
		t.Errorf("Build = %q", got)
	}
	if !v.IsPrerelease() {
		t.Error("IsPrerelease = false")
	}
	if mustParse(t, "1.2.3").IsPrerelease() {
		t.Error("IsPrerelease = true for a release version")
	}
}
