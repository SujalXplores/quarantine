// Package semver implements Semantic Versioning 2.0.0 parsing, precedence and
// npm style range matching with a hand written recursive descent parser.
package semver

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Version is a parsed semantic version. Build metadata is retained for
// printing but ignored for precedence, per spec section 10.
type Version struct {
	Major uint64
	Minor uint64
	Patch uint64

	pre   []preID
	build []string
}

// preID is one dot separated prerelease identifier.
type preID struct {
	num     uint64
	str     string
	numeric bool
}

// ParseError describes where and why a version or range failed to parse.
type ParseError struct {
	Input  string
	Offset int
	Msg    string
}

// Error implements the error interface.
func (e *ParseError) Error() string {
	return fmt.Sprintf("semver: %q at offset %d: %s", e.Input, e.Offset, e.Msg)
}

type parser struct {
	src string
	i   int
}

func (p *parser) errf(format string, args ...any) error {
	return &ParseError{Input: p.src, Offset: p.i, Msg: fmt.Sprintf(format, args...)}
}

func (p *parser) eof() bool { return p.i >= len(p.src) }

func (p *parser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.src[p.i]
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isIdentChar(c byte) bool {
	return isDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-'
}

// number scans a numeric identifier. Leading zeroes are rejected, per spec
// section 2.
func (p *parser) number(what string) (uint64, error) {
	start := p.i
	for !p.eof() && isDigit(p.peek()) {
		p.i++
	}
	if p.i == start {
		return 0, p.errf("%s: expected a digit, found %s", what, p.describe())
	}
	digits := p.src[start:p.i]
	if len(digits) > 1 && digits[0] == '0' {
		p.i = start
		return 0, p.errf("%s: %q has a leading zero", what, digits)
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		p.i = start
		return 0, p.errf("%s: %q does not fit in 64 bits", what, digits)
	}
	return n, nil
}

func (p *parser) describe() string {
	if p.eof() {
		return "end of input"
	}
	return fmt.Sprintf("%q", string(p.src[p.i]))
}

func (p *parser) expect(c byte, what string) error {
	if p.peek() != c {
		return p.errf("%s: expected %q, found %s", what, string(c), p.describe())
	}
	p.i++
	return nil
}

// identifiers scans a dot separated identifier list for a prerelease or build
// section.
func (p *parser) identifiers(what string) ([]string, error) {
	var out []string
	for {
		start := p.i
		for !p.eof() && isIdentChar(p.peek()) {
			p.i++
		}
		if p.i == start {
			return nil, p.errf("%s: empty identifier", what)
		}
		out = append(out, p.src[start:p.i])
		if p.peek() != '.' {
			return out, nil
		}
		p.i++
	}
}

func toPreIDs(raw []string, p *parser) ([]preID, error) {
	out := make([]preID, len(raw))
	for i, s := range raw {
		if allDigits(s) {
			if len(s) > 1 && s[0] == '0' {
				return nil, p.errf("prerelease identifier %q has a leading zero", s)
			}
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				return nil, p.errf("prerelease identifier %q does not fit in 64 bits", s)
			}
			out[i] = preID{num: n, numeric: true}
			continue
		}
		out[i] = preID{str: s}
	}
	return out, nil
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return len(s) > 0
}

// Parse reads a complete version. A leading "v" or "=" is tolerated because
// registries publish both spellings; everything else is strict.
func Parse(s string) (Version, error) {
	p := &parser{src: s}
	v, err := p.version()
	if err != nil {
		return Version{}, err
	}
	if !p.eof() {
		return Version{}, p.errf("trailing input %q", p.src[p.i:])
	}
	return v, nil
}

func (p *parser) version() (Version, error) {
	var v Version
	if p.peek() == '=' {
		p.i++
	}
	if c := p.peek(); c == 'v' || c == 'V' {
		p.i++
	}
	var err error
	if v.Major, err = p.number("major"); err != nil {
		return Version{}, err
	}
	if err = p.expect('.', "after major"); err != nil {
		return Version{}, err
	}
	if v.Minor, err = p.number("minor"); err != nil {
		return Version{}, err
	}
	if err = p.expect('.', "after minor"); err != nil {
		return Version{}, err
	}
	if v.Patch, err = p.number("patch"); err != nil {
		return Version{}, err
	}
	if p.peek() == '-' {
		p.i++
		raw, err := p.identifiers("prerelease")
		if err != nil {
			return Version{}, err
		}
		if v.pre, err = toPreIDs(raw, p); err != nil {
			return Version{}, err
		}
	}
	if p.peek() == '+' {
		p.i++
		build, err := p.identifiers("build metadata")
		if err != nil {
			return Version{}, err
		}
		v.build = build
	}
	return v, nil
}

// Prerelease returns the dot joined prerelease identifiers, empty if there are
// none.
func (v Version) Prerelease() string {
	parts := make([]string, len(v.pre))
	for i, id := range v.pre {
		if id.numeric {
			parts[i] = strconv.FormatUint(id.num, 10)
			continue
		}
		parts[i] = id.str
	}
	return strings.Join(parts, ".")
}

// Build returns the dot joined build metadata, empty if there is none.
func (v Version) Build() string { return strings.Join(v.build, ".") }

// IsPrerelease reports whether the version carries a prerelease section.
func (v Version) IsPrerelease() bool { return len(v.pre) > 0 }

// String renders the version in canonical form.
func (v Version) String() string {
	var b strings.Builder
	b.WriteString(strconv.FormatUint(v.Major, 10))
	b.WriteByte('.')
	b.WriteString(strconv.FormatUint(v.Minor, 10))
	b.WriteByte('.')
	b.WriteString(strconv.FormatUint(v.Patch, 10))
	if len(v.pre) > 0 {
		b.WriteByte('-')
		b.WriteString(v.Prerelease())
	}
	if len(v.build) > 0 {
		b.WriteByte('+')
		b.WriteString(v.Build())
	}
	return b.String()
}

// Compare orders a and b by precedence, returning -1, 0 or 1. Build metadata
// is ignored, per spec section 10.
func Compare(a, b Version) int {
	if c := cmpUint(a.Major, b.Major); c != 0 {
		return c
	}
	if c := cmpUint(a.Minor, b.Minor); c != 0 {
		return c
	}
	if c := cmpUint(a.Patch, b.Patch); c != 0 {
		return c
	}
	return comparePre(a.pre, b.pre)
}

func cmpUint(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// comparePre implements spec section 11: a version with a prerelease has lower
// precedence than the same version without one, numeric identifiers compare
// numerically, and a numeric identifier is always lower than an alphanumeric.
func comparePre(a, b []preID) int {
	switch {
	case len(a) == 0 && len(b) == 0:
		return 0
	case len(a) == 0:
		return 1
	case len(b) == 0:
		return -1
	}
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		switch {
		case a[i].numeric && b[i].numeric:
			if c := cmpUint(a[i].num, b[i].num); c != 0 {
				return c
			}
		case a[i].numeric:
			return -1
		case b[i].numeric:
			return 1
		default:
			if c := strings.Compare(a[i].str, b[i].str); c != 0 {
				return c
			}
		}
	}
	return cmpUint(uint64(len(a)), uint64(len(b)))
}

// sameRelease reports whether a and b share a major.minor.patch tuple.
func sameRelease(a, b Version) bool {
	return a.Major == b.Major && a.Minor == b.Minor && a.Patch == b.Patch
}

// Sort orders vs in ascending precedence.
func Sort(vs []Version) {
	sort.Slice(vs, func(i, j int) bool { return Compare(vs[i], vs[j]) < 0 })
}
