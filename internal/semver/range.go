package semver

import (
	"fmt"
	"strings"
)

type op int

const (
	opEQ op = iota
	opGT
	opGTE
	opLT
	opLTE
)

func (o op) String() string {
	switch o {
	case opGT:
		return ">"
	case opGTE:
		return ">="
	case opLT:
		return "<"
	case opLTE:
		return "<="
	}
	return "="
}

type comparator struct {
	op op
	v  Version
}

func (c comparator) String() string { return c.op.String() + c.v.String() }

func (c comparator) test(v Version) bool {
	cmp := Compare(v, c.v)
	switch c.op {
	case opEQ:
		return cmp == 0
	case opGT:
		return cmp > 0
	case opGTE:
		return cmp >= 0
	case opLT:
		return cmp < 0
	case opLTE:
		return cmp <= 0
	}
	return false
}

// Range is a parsed npm style version range: an OR of comparator sets, each of
// which is an AND of comparators.
type Range struct {
	src  string
	sets [][]comparator
}

// String returns the range text ParseRange was given.
func (r Range) String() string { return r.src }

// Desugared renders the comparator sets the range was reduced to. It is what
// "quarantine why" prints so the resolver's reasoning is visible.
func (r Range) Desugared() string {
	sets := make([]string, len(r.sets))
	for i, set := range r.sets {
		parts := make([]string, len(set))
		for j, c := range set {
			parts[j] = c.String()
		}
		sets[i] = strings.Join(parts, " ")
	}
	return strings.Join(sets, " || ")
}

// partial is a version with any of its numeric parts left unspecified by an
// x-range.
type partial struct {
	major, minor, patch          uint64
	hasMajor, hasMinor, hasPatch bool
	pre                          []preID
}

// ParseRange parses an npm range. Build metadata inside a range comparator is
// rejected rather than silently dropped; see the limits section of the README.
func ParseRange(s string) (Range, error) {
	trimmed := strings.TrimSpace(s)
	r := Range{src: s}
	if trimmed == "" {
		trimmed = "*"
	}
	for _, alt := range strings.Split(trimmed, "||") {
		set, err := parseComparatorSet(s, alt)
		if err != nil {
			return Range{}, err
		}
		r.sets = append(r.sets, set)
	}
	return r, nil
}

func parseComparatorSet(src, alt string) ([]comparator, error) {
	fields := strings.Fields(alt)
	if len(fields) == 0 {
		fields = []string{"*"}
	}
	fields = joinLooseOperators(fields)

	var out []comparator
	for i := 0; i < len(fields); i++ {
		if i+2 < len(fields) && fields[i+1] == "-" {
			cs, err := hyphenRange(src, fields[i], fields[i+2])
			if err != nil {
				return nil, err
			}
			out = append(out, cs...)
			i += 2
			continue
		}
		if fields[i] == "-" {
			return nil, &ParseError{Input: src, Offset: 0, Msg: "hyphen range needs a version on both sides"}
		}
		cs, err := simpleComparator(src, fields[i])
		if err != nil {
			return nil, err
		}
		out = append(out, cs...)
	}
	if len(out) == 0 {
		return nil, &ParseError{Input: src, Offset: 0, Msg: "empty comparator set"}
	}
	return out, nil
}

// joinLooseOperators merges a bare operator with the version that follows it,
// so ">= 1.2.3" behaves the same as ">=1.2.3".
func joinLooseOperators(fields []string) []string {
	out := make([]string, 0, len(fields))
	for i := 0; i < len(fields); i++ {
		switch fields[i] {
		case ">", ">=", "<", "<=", "=", "^", "~":
			if i+1 < len(fields) && fields[i+1] != "-" {
				out = append(out, fields[i]+fields[i+1])
				i++
				continue
			}
		}
		out = append(out, fields[i])
	}
	return out
}

func splitOp(s string) (op, string) {
	switch {
	case strings.HasPrefix(s, ">="):
		return opGTE, s[2:]
	case strings.HasPrefix(s, "<="):
		return opLTE, s[2:]
	case strings.HasPrefix(s, ">"):
		return opGT, s[1:]
	case strings.HasPrefix(s, "<"):
		return opLT, s[1:]
	}
	return opEQ, s
}

func simpleComparator(src, field string) ([]comparator, error) {
	build := func(rest string, f func(partial) []comparator) ([]comparator, error) {
		if rest == "" {
			return nil, &ParseError{Input: src, Offset: 0, Msg: fmt.Sprintf("comparator %q has no version after its operator", field)}
		}
		p, err := parsePartial(src, rest)
		if err != nil {
			return nil, err
		}
		return f(p), nil
	}
	switch {
	case strings.HasPrefix(field, "^"):
		return build(field[1:], caret)
	case strings.HasPrefix(field, "~>"):
		return build(field[2:], tilde)
	case strings.HasPrefix(field, "~"):
		return build(field[1:], tilde)
	}
	o, rest := splitOp(field)
	if rest != field {
		return build(rest, func(p partial) []comparator { return relational(o, p) })
	}
	p, err := parsePartial(src, rest)
	if err != nil {
		return nil, err
	}
	return relational(o, p), nil
}

func relational(o op, p partial) []comparator {
	switch o {
	case opGT:
		if !p.hasMajor {
			return []comparator{{opLT, zero()}}
		}
		if !p.hasMinor {
			return []comparator{{opGTE, Version{Major: p.major + 1}}}
		}
		if !p.hasPatch {
			return []comparator{{opGTE, Version{Major: p.major, Minor: p.minor + 1}}}
		}
		return []comparator{{opGT, p.full()}}
	case opGTE:
		if !p.hasMajor {
			return []comparator{{opGTE, zero()}}
		}
		if !p.hasMinor {
			return []comparator{{opGTE, Version{Major: p.major}}}
		}
		if !p.hasPatch {
			return []comparator{{opGTE, Version{Major: p.major, Minor: p.minor}}}
		}
		return []comparator{{opGTE, p.full()}}
	case opLT:
		if !p.hasMajor {
			return []comparator{{opLT, zero()}}
		}
		if !p.hasMinor {
			return []comparator{{opLT, Version{Major: p.major}}}
		}
		if !p.hasPatch {
			return []comparator{{opLT, Version{Major: p.major, Minor: p.minor}}}
		}
		return []comparator{{opLT, p.full()}}
	case opLTE:
		if !p.hasMajor {
			return []comparator{{opGTE, zero()}}
		}
		if !p.hasMinor {
			return []comparator{{opLT, Version{Major: p.major + 1}}}
		}
		if !p.hasPatch {
			return []comparator{{opLT, Version{Major: p.major, Minor: p.minor + 1}}}
		}
		return []comparator{{opLTE, p.full()}}
	}
	if !p.hasMajor {
		return []comparator{{opGTE, zero()}}
	}
	if !p.hasMinor {
		return []comparator{
			{opGTE, Version{Major: p.major}},
			{opLT, Version{Major: p.major + 1}},
		}
	}
	if !p.hasPatch {
		return []comparator{
			{opGTE, Version{Major: p.major, Minor: p.minor}},
			{opLT, Version{Major: p.major, Minor: p.minor + 1}},
		}
	}
	return []comparator{{opEQ, p.full()}}
}

func caret(p partial) []comparator {
	if !p.hasMajor {
		return []comparator{{opGTE, zero()}}
	}
	lower := comparator{opGTE, p.full()}
	switch {
	case !p.hasMinor:
		return []comparator{lower, {opLT, Version{Major: p.major + 1}}}
	case !p.hasPatch:
		if p.major == 0 {
			return []comparator{lower, {opLT, Version{Minor: p.minor + 1}}}
		}
		return []comparator{lower, {opLT, Version{Major: p.major + 1}}}
	case p.major > 0:
		return []comparator{lower, {opLT, Version{Major: p.major + 1}}}
	case p.minor > 0:
		return []comparator{lower, {opLT, Version{Minor: p.minor + 1}}}
	}
	return []comparator{lower, {opLT, Version{Patch: p.patch + 1}}}
}

func tilde(p partial) []comparator {
	if !p.hasMajor {
		return []comparator{{opGTE, zero()}}
	}
	lower := comparator{opGTE, p.full()}
	if !p.hasMinor {
		return []comparator{lower, {opLT, Version{Major: p.major + 1}}}
	}
	return []comparator{lower, {opLT, Version{Major: p.major, Minor: p.minor + 1}}}
}

func hyphenRange(src, lo, hi string) ([]comparator, error) {
	l, err := parsePartial(src, lo)
	if err != nil {
		return nil, err
	}
	h, err := parsePartial(src, hi)
	if err != nil {
		return nil, err
	}
	out := relational(opGTE, l)
	if !h.hasMajor {
		return out, nil
	}
	return append(out, relational(opLTE, h)...), nil
}

func zero() Version { return Version{} }

func (p partial) full() Version {
	return Version{Major: p.major, Minor: p.minor, Patch: p.patch, pre: p.pre}
}

var componentNames = [3]string{"major", "minor", "patch"}

// parsePartial reads a version where major, minor or patch may be x, X or *.
// A concrete component after a wildcard ("1.x.3") is rejected rather than
// quietly reinterpreted.
func parsePartial(src, s string) (partial, error) {
	if s == "" {
		return partial{}, nil
	}
	if i := strings.IndexByte(s, '+'); i >= 0 {
		return partial{}, &ParseError{
			Input:  src,
			Offset: i,
			Msg:    fmt.Sprintf("build metadata %q is not supported inside a range comparator", s[i:]),
		}
	}
	p := &parser{src: s}
	if p.peek() == '=' {
		p.i++
	}
	if c := p.peek(); c == 'v' || c == 'V' {
		p.i++
	}

	var (
		nums [3]uint64
		have [3]bool
		n    int
	)
	for {
		concrete, val, err := p.rangeNumber(componentNames[n])
		if err != nil {
			return partial{}, wrap(src, err)
		}
		nums[n], have[n] = val, concrete
		n++
		if n == 3 || p.peek() != '.' {
			break
		}
		p.i++
	}
	for i := 1; i < n; i++ {
		if have[i] && !have[i-1] {
			return partial{}, &ParseError{
				Input:  src,
				Offset: p.i,
				Msg:    fmt.Sprintf("%q names a %s after a wildcard %s", s, componentNames[i], componentNames[i-1]),
			}
		}
	}

	out := partial{
		major: nums[0], minor: nums[1], patch: nums[2],
		hasMajor: have[0], hasMinor: n > 1 && have[1], hasPatch: n > 2 && have[2],
	}
	if p.peek() == '-' {
		if !out.hasPatch {
			return partial{}, &ParseError{
				Input:  src,
				Offset: p.i,
				Msg:    fmt.Sprintf("%q attaches a prerelease to a partial version, name all three of major.minor.patch", s),
			}
		}
		p.i++
		raw, err := p.identifiers("prerelease")
		if err != nil {
			return partial{}, wrap(src, err)
		}
		if out.pre, err = toPreIDs(raw, p); err != nil {
			return partial{}, wrap(src, err)
		}
	}
	if !p.eof() {
		return partial{}, &ParseError{Input: src, Offset: p.i, Msg: fmt.Sprintf("trailing input %q in comparator", s[p.i:])}
	}
	return out, nil
}

func wrap(src string, err error) error {
	if e, ok := err.(*ParseError); ok {
		return &ParseError{Input: src, Offset: e.Offset, Msg: e.Msg}
	}
	return err
}

// rangeNumber scans one component of an x-range. It reports whether the
// component was a concrete number.
func (p *parser) rangeNumber(what string) (bool, uint64, error) {
	switch p.peek() {
	case 'x', 'X', '*':
		p.i++
		return false, 0, nil
	}
	n, err := p.number(what)
	if err != nil {
		return false, 0, err
	}
	return true, n, nil
}

// Match reports whether v satisfies r. A prerelease version satisfies a
// comparator set only when that set names a prerelease at the same
// major.minor.patch, which is the npm rule most reimplementations get wrong.
func (r Range) Match(v Version) bool {
	for _, set := range r.sets {
		if matchSet(set, v) {
			return true
		}
	}
	return false
}

func matchSet(set []comparator, v Version) bool {
	for _, c := range set {
		if !c.test(v) {
			return false
		}
	}
	if !v.IsPrerelease() {
		return true
	}
	for _, c := range set {
		if c.v.IsPrerelease() && sameRelease(c.v, v) {
			return true
		}
	}
	return false
}

// MaxSatisfying returns the highest version in vs that satisfies r.
func MaxSatisfying(vs []Version, r Range) (Version, bool) {
	var best Version
	found := false
	for _, v := range vs {
		if !r.Match(v) {
			continue
		}
		if !found || Compare(v, best) > 0 {
			best, found = v, true
		}
	}
	return best, found
}
