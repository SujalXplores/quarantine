// Package glob matches npm package names against shell-style glob patterns.
package glob

import (
	"fmt"
	"strings"
)

// Pattern is a compiled glob pattern.
type Pattern struct {
	src    string
	tokens []token
}

type tokenKind int

const (
	tokLiteral tokenKind = iota
	tokAny
	tokStar
	tokGlobStar
	tokClass
)

type token struct {
	kind    tokenKind
	lit     byte
	negated bool
	ranges  []rng
}

type rng struct{ lo, hi byte }

// Compile parses pat. It reports an error for an unterminated character class
// or an empty pattern.
func Compile(pat string) (Pattern, error) {
	if pat == "" {
		return Pattern{}, fmt.Errorf("glob: empty pattern")
	}
	var toks []token
	for i := 0; i < len(pat); {
		switch c := pat[i]; c {
		case '*':
			if i+1 < len(pat) && pat[i+1] == '*' {
				for i < len(pat) && pat[i] == '*' {
					i++
				}
				toks = append(toks, token{kind: tokGlobStar})
				continue
			}
			toks = append(toks, token{kind: tokStar})
			i++
		case '?':
			toks = append(toks, token{kind: tokAny})
			i++
		case '[':
			t, n, err := parseClass(pat[i:])
			if err != nil {
				return Pattern{}, fmt.Errorf("glob %q: %w", pat, err)
			}
			toks = append(toks, t)
			i += n
		case '\\':
			if i+1 >= len(pat) {
				return Pattern{}, fmt.Errorf("glob %q: trailing backslash", pat)
			}
			toks = append(toks, token{kind: tokLiteral, lit: pat[i+1]})
			i += 2
		default:
			toks = append(toks, token{kind: tokLiteral, lit: c})
			i++
		}
	}
	return Pattern{src: pat, tokens: toks}, nil
}

func parseClass(s string) (token, int, error) {
	t := token{kind: tokClass}
	i := 1
	if i < len(s) && (s[i] == '!' || s[i] == '^') {
		t.negated = true
		i++
	}
	// A ']' in the first position is a literal member, per POSIX bracket rules.
	if i < len(s) && s[i] == ']' {
		t.ranges = append(t.ranges, rng{']', ']'})
		i++
	}
	for i < len(s) && s[i] != ']' {
		lo := s[i]
		i++
		if i+1 < len(s) && s[i] == '-' && s[i+1] != ']' {
			hi := s[i+1]
			if hi < lo {
				return token{}, 0, fmt.Errorf("reversed range %c-%c", lo, hi)
			}
			t.ranges = append(t.ranges, rng{lo, hi})
			i += 2
			continue
		}
		t.ranges = append(t.ranges, rng{lo, lo})
	}
	if i >= len(s) {
		return token{}, 0, fmt.Errorf("unterminated character class")
	}
	if len(t.ranges) == 0 {
		return token{}, 0, fmt.Errorf("empty character class")
	}
	return t, i + 1, nil
}

// String returns the pattern text Compile was given.
func (p Pattern) String() string { return p.src }

// Match reports whether name matches p. A single star does not cross the '/'
// that separates an npm scope from the package name; '**' does.
func (p Pattern) Match(name string) bool {
	var (
		ti, ni       int
		starT, starN = -1, -1
		starKind     tokenKind
	)
	for ni < len(name) {
		if ti < len(p.tokens) {
			t := p.tokens[ti]
			if t.kind == tokStar || t.kind == tokGlobStar {
				starT, starN, starKind = ti, ni, t.kind
				ti++
				continue
			}
			if matchOne(t, name[ni]) {
				ti++
				ni++
				continue
			}
		}
		// Backtrack by widening the most recent star one byte. The greedy
		// restart is only legal if that byte is one the star may cover.
		if starT < 0 || (starKind == tokStar && name[starN] == '/') {
			return false
		}
		starN++
		ti, ni = starT+1, starN
	}
	for ti < len(p.tokens) && (p.tokens[ti].kind == tokStar || p.tokens[ti].kind == tokGlobStar) {
		ti++
	}
	return ti == len(p.tokens)
}

func matchOne(t token, c byte) bool {
	switch t.kind {
	case tokLiteral:
		return t.lit == c
	case tokAny:
		return c != '/'
	case tokClass:
		in := false
		for _, r := range t.ranges {
			if c >= r.lo && c <= r.hi {
				in = true
				break
			}
		}
		return in != t.negated
	}
	return false
}

// Set is a list of patterns matched as a union.
type Set struct {
	pats []Pattern
}

// CompileSet compiles a comma separated pattern list. An empty string
// compiles to a set that matches nothing.
func CompileSet(list string) (Set, error) {
	var s Set
	for _, raw := range strings.Split(list, ",") {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		c, err := Compile(p)
		if err != nil {
			return Set{}, err
		}
		s.pats = append(s.pats, c)
	}
	return s, nil
}

// Match returns the first pattern in s that matches name.
func (s Set) Match(name string) (Pattern, bool) {
	for _, p := range s.pats {
		if p.Match(name) {
			return p, true
		}
	}
	return Pattern{}, false
}

// Len returns the number of patterns in the set.
func (s Set) Len() int { return len(s.pats) }

// String renders the set the way it appeared in configuration.
func (s Set) String() string {
	parts := make([]string, len(s.pats))
	for i, p := range s.pats {
		parts[i] = p.src
	}
	return strings.Join(parts, ",")
}
