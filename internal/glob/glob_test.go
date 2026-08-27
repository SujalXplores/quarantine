package glob

import "testing"

func TestMatch(t *testing.T) {
	cases := []struct {
		pat  string
		name string
		want bool
	}{
		{"evil-pkg", "evil-pkg", true},
		{"evil-pkg", "evil-pkgs", false},
		{"evil-pkg", "evil-pk", false},
		{"evil-*", "evil-pkg", true},
		{"evil-*", "evil-", true},
		{"evil-*", "evil", false},
		{"evil-*", "not-evil-pkg", false},
		{"*", "lodash", true},
		{"*", "", true},
		{"*", "@scope/name", false},
		{"**", "@scope/name", true},
		{"@myorg/*", "@myorg/ui", true},
		{"@myorg/*", "@myorg/ui/sub", false},
		{"@myorg/**", "@myorg/ui/sub", true},
		{"@*/ui", "@myorg/ui", true},
		{"@*/*", "@myorg/ui", true},
		{"?ash", "hash", true},
		{"?ash", "ash", false},
		{"?", "/", false},
		{"a?c", "a/c", false},
		{"[abc]at", "bat", true},
		{"[abc]at", "dat", false},
		{"[a-c]at", "cat", true},
		{"[a-c]at", "dat", false},
		{"[!a-c]at", "dat", true},
		{"[!a-c]at", "bat", false},
		{"[]]x", "]x", true},
		{"left*right", "leftmiddleright", true},
		{"left*right", "leftright", true},
		{"left*right", "leftrigh", false},
		{"*-*", "a-b", true},
		{"*-*", "ab", false},
		{"a*b*c", "axxbyyc", true},
		{"a*b*c", "axxcyyb", false},
		{"lodash", "LODASH", false},
		{"**/evil", "@a/b/evil", true},
		{"\\*", "*", true},
		{"\\*", "x", false},
	}
	for _, c := range cases {
		p, err := Compile(c.pat)
		if err != nil {
			t.Fatalf("Compile(%q): %v", c.pat, err)
		}
		if got := p.Match(c.name); got != c.want {
			t.Errorf("Compile(%q).Match(%q) = %v, want %v", c.pat, c.name, got, c.want)
		}
	}
}

func TestCompileErrors(t *testing.T) {
	for _, pat := range []string{"", "[abc", "[]", "[z-a]", "trail\\"} {
		if _, err := Compile(pat); err == nil {
			t.Errorf("Compile(%q) = nil error, want error", pat)
		}
	}
}

func TestSet(t *testing.T) {
	s, err := CompileSet("evil-*, @bad/**,  ")
	if err != nil {
		t.Fatal(err)
	}
	if s.Len() != 2 {
		t.Fatalf("Len = %d, want 2", s.Len())
	}
	if p, ok := s.Match("evil-pkg"); !ok || p.String() != "evil-*" {
		t.Errorf("Match(evil-pkg) = %q, %v", p.String(), ok)
	}
	if p, ok := s.Match("@bad/deep/thing"); !ok || p.String() != "@bad/**" {
		t.Errorf("Match(@bad/deep/thing) = %q, %v", p.String(), ok)
	}
	if _, ok := s.Match("lodash"); ok {
		t.Error("Match(lodash) = true, want false")
	}
	if got := s.String(); got != "evil-*,@bad/**" {
		t.Errorf("String = %q", got)
	}
}

func TestEmptySetMatchesNothing(t *testing.T) {
	s, err := CompileSet("")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Match("anything"); ok {
		t.Error("empty set matched")
	}
}

func TestSetCompileError(t *testing.T) {
	if _, err := CompileSet("ok-*,[bad"); err == nil {
		t.Error("CompileSet = nil error, want error")
	}
}
