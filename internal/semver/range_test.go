package semver

import "testing"

func TestRangeDesugar(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"1.2.3", "=1.2.3"},
		{"=1.2.3", "=1.2.3"},
		{"v1.2.3", "=1.2.3"},
		{"*", ">=0.0.0"},
		{"x", ">=0.0.0"},
		{"", ">=0.0.0"},
		{"1", ">=1.0.0 <2.0.0"},
		{"1.x", ">=1.0.0 <2.0.0"},
		{"1.2", ">=1.2.0 <1.3.0"},
		{"1.2.x", ">=1.2.0 <1.3.0"},
		{"1.x.x", ">=1.0.0 <2.0.0"},
		{"^1.2.3", ">=1.2.3 <2.0.0"},
		{"^0.2.3", ">=0.2.3 <0.3.0"},
		{"^0.0.3", ">=0.0.3 <0.0.4"},
		{"^1.2.x", ">=1.2.0 <2.0.0"},
		{"^0.0.x", ">=0.0.0 <0.1.0"},
		{"^0.0", ">=0.0.0 <0.1.0"},
		{"^1.x", ">=1.0.0 <2.0.0"},
		{"^0.x", ">=0.0.0 <1.0.0"},
		{"^1.2.3-beta.2", ">=1.2.3-beta.2 <2.0.0"},
		{"~1.2.3", ">=1.2.3 <1.3.0"},
		{"~1.2", ">=1.2.0 <1.3.0"},
		{"~1", ">=1.0.0 <2.0.0"},
		{"~0.2.3", ">=0.2.3 <0.3.0"},
		{"~0.2", ">=0.2.0 <0.3.0"},
		{"~>1.2.3", ">=1.2.3 <1.3.0"},
		{">1.2.3", ">1.2.3"},
		{">1.2", ">=1.3.0"},
		{">1", ">=2.0.0"},
		{">=1.2.3", ">=1.2.3"},
		{">=1.2", ">=1.2.0"},
		{"<1.2.3", "<1.2.3"},
		{"<1.2", "<1.2.0"},
		{"<=1.2.3", "<=1.2.3"},
		{"<=1.2", "<1.3.0"},
		{">= 1.2.3", ">=1.2.3"},
		{"1.2.3 - 2.3.4", ">=1.2.3 <=2.3.4"},
		{"1.2 - 2.3", ">=1.2.0 <2.4.0"},
		{"1.2.3 - 2.3", ">=1.2.3 <2.4.0"},
		{"1.2.3 - 2", ">=1.2.3 <3.0.0"},
		{"1.2.3 - *", ">=1.2.3"},
		{">=1.2.3 <2.0.0", ">=1.2.3 <2.0.0"},
		{"1.2.7 || >=1.2.9 <2.0.0", "=1.2.7 || >=1.2.9 <2.0.0"},
		{"^1.0.0 || ^2.0.0", ">=1.0.0 <2.0.0 || >=2.0.0 <3.0.0"},
	}
	for _, c := range cases {
		r, err := ParseRange(c.in)
		if err != nil {
			t.Errorf("ParseRange(%q): %v", c.in, err)
			continue
		}
		if got := r.Desugared(); got != c.want {
			t.Errorf("ParseRange(%q).Desugared() = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestRangeMatch(t *testing.T) {
	cases := []struct {
		rng  string
		ver  string
		want bool
	}{
		{"1.2.3", "1.2.3", true},
		{"1.2.3", "1.2.4", false},
		{"*", "1.2.3", true},
		{"*", "0.0.0", true},
		{"*", "1.0.0-alpha", false},
		{"^1.2.3", "1.2.3", true},
		{"^1.2.3", "1.9.9", true},
		{"^1.2.3", "2.0.0", false},
		{"^1.2.3", "1.2.2", false},
		{"^0.2.3", "0.2.9", true},
		{"^0.2.3", "0.3.0", false},
		{"^0.0.3", "0.0.3", true},
		{"^0.0.3", "0.0.4", false},
		{"~1.2.3", "1.2.9", true},
		{"~1.2.3", "1.3.0", false},
		{"~1.2", "1.2.99", true},
		{"~1.2", "1.3.0", false},
		{">1.2.3", "1.2.4", true},
		{">1.2.3", "1.2.3", false},
		{">=1.2.3", "1.2.3", true},
		{"<2.0.0", "1.9.9", true},
		{"<2.0.0", "2.0.0", false},
		{"<=2.0.0", "2.0.0", true},
		{"1.2.3 - 2.3.4", "2.3.4", true},
		{"1.2.3 - 2.3.4", "2.3.5", false},
		{"1.2.3 - 2.3.4", "1.2.2", false},
		{"1.2 - 2.3", "2.3.9", true},
		{"1.2 - 2.3", "2.4.0", false},
		{"1.x", "1.99.99", true},
		{"1.x", "2.0.0", false},
		{"1.2.x", "1.2.99", true},
		{"1.2.x", "1.3.0", false},
		{"1.2.7 || >=1.2.9 <2.0.0", "1.2.7", true},
		{"1.2.7 || >=1.2.9 <2.0.0", "1.2.8", false},
		{"1.2.7 || >=1.2.9 <2.0.0", "1.4.6", true},
		{"1.2.7 || >=1.2.9 <2.0.0", "2.0.0", false},
		{">=1.2.3 <2.0.0", "2.0.0-rc.1", false},
		{">=1.2.3-alpha <2.0.0", "1.2.3-beta", true},
		{">=1.2.3-alpha <2.0.0", "1.2.4-beta", false},
		{">=1.2.3-alpha <2.0.0", "1.5.0", true},
		{"^1.2.3-beta.2", "1.2.3-beta.3", true},
		{"^1.2.3-beta.2", "1.2.3-beta.1", false},
		{"^1.2.3-beta.2", "1.2.4-beta.1", false},
		{"^1.2.3-beta.2", "1.9.0", true},
		{"1.2.3-alpha", "1.2.3-alpha", true},
		{"1.2.3-alpha", "1.2.3", false},
		{">1.2.3-alpha", "1.2.3-beta", true},
		{">=0.0.0", "0.0.0", true},
		{">=0.0.0", "0.0.1-pre", false},
		{"<0.0.0", "0.0.0", false},
		{">*", "1.0.0", false},
		{"<=*", "1.0.0", true},
		{"^0.0.0", "0.0.0", true},
		{"^0.0.0", "0.0.1", false},
	}
	for _, c := range cases {
		r, err := ParseRange(c.rng)
		if err != nil {
			t.Errorf("ParseRange(%q): %v", c.rng, err)
			continue
		}
		v := mustParse(t, c.ver)
		if got := r.Match(v); got != c.want {
			t.Errorf("ParseRange(%q).Match(%q) = %v, want %v (desugared %s)", c.rng, c.ver, got, c.want, r.Desugared())
		}
	}
}

func TestParseRangeInvalid(t *testing.T) {
	cases := []string{
		"1.2.3+build",
		">=1.2.3+build.1",
		"1.x.3",
		"x.2.3",
		"1.2.x-beta",
		"1.2-beta",
		"1.2.3 - ",
		"- 1.2.3",
		"not-a-version",
		"1.2.3 || garbage",
		"^01.2.3",
		"1.2.3-",
		">=1.2.3 <",
	}
	for _, in := range cases {
		if r, err := ParseRange(in); err == nil {
			t.Errorf("ParseRange(%q) = %s, want error", in, r.Desugared())
		}
	}
}

func TestMaxSatisfying(t *testing.T) {
	all := []string{"1.0.0", "1.2.0", "1.2.3", "1.9.9", "2.0.0", "2.1.0-rc.1"}
	vs := make([]Version, len(all))
	for i, s := range all {
		vs[i] = mustParse(t, s)
	}
	cases := []struct {
		rng  string
		want string
	}{
		{"^1.0.0", "1.9.9"},
		{"~1.2.0", "1.2.3"},
		{"*", "2.0.0"},
		{">=2.0.0", "2.0.0"},
		{"^3.0.0", ""},
		{"1.0.0 || 2.0.0", "2.0.0"},
	}
	for _, c := range cases {
		r, err := ParseRange(c.rng)
		if err != nil {
			t.Fatalf("ParseRange(%q): %v", c.rng, err)
		}
		got, ok := MaxSatisfying(vs, r)
		if c.want == "" {
			if ok {
				t.Errorf("MaxSatisfying(%q) = %s, want no match", c.rng, got)
			}
			continue
		}
		if !ok || got.String() != c.want {
			t.Errorf("MaxSatisfying(%q) = %s (%v), want %s", c.rng, got, ok, c.want)
		}
	}
}

func TestRangeStringKeepsSource(t *testing.T) {
	r, err := ParseRange("  ^1.2.3 || ~2.0.0 ")
	if err != nil {
		t.Fatal(err)
	}
	if got := r.String(); got != "  ^1.2.3 || ~2.0.0 " {
		t.Errorf("String = %q", got)
	}
}

func TestBuildMetadataRejectedInRange(t *testing.T) {
	_, err := ParseRange(">=1.2.3+build")
	if err == nil {
		t.Fatal("ParseRange = nil error, want error")
	}
	pe, ok := err.(*ParseError)
	if !ok {
		t.Fatalf("error %v is not a *ParseError", err)
	}
	if pe.Msg == "" {
		t.Error("empty message")
	}
}
