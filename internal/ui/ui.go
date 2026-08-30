// Package ui renders terminal output: colour when a terminal is attached,
// plain text otherwise, plus the few layout helpers the reports share.
package ui

import (
	"fmt"
	"io"
	"os"
	"strings"

	"quarantine/internal/policy"
)

// Width is the column at which report prose is wrapped.
const Width = 96

// Style writes ANSI escapes when the destination is a terminal and the
// environment has not asked for plain output.
type Style struct {
	on bool
}

// New reports whether w can carry colour, honouring NO_COLOR and TERM=dumb.
func New(w io.Writer) Style {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return Style{}
	}
	f, ok := w.(*os.File)
	if !ok {
		return Style{}
	}
	info, err := f.Stat()
	if err != nil {
		return Style{}
	}
	return Style{on: info.Mode()&os.ModeCharDevice != 0}
}

func (s Style) wrap(code, text string) string {
	if !s.on {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

// Bold, Dim and the colours return text unchanged when colour is off.
func (s Style) Bold(text string) string   { return s.wrap("1", text) }
func (s Style) Dim(text string) string    { return s.wrap("2", text) }
func (s Style) Red(text string) string    { return s.wrap("31", text) }
func (s Style) Yellow(text string) string { return s.wrap("33", text) }
func (s Style) Green(text string) string  { return s.wrap("32", text) }

// Action colours a verdict word: red blocks, yellow flags, green allows.
func (s Style) Action(a policy.Action) string {
	switch a {
	case policy.Block:
		return s.Red(a.String())
	case policy.Flag:
		return s.Yellow(a.String())
	}
	return s.Green(a.String())
}

// Heading prints a section title with a rule under it.
func (s Style) Heading(w io.Writer, title string) {
	fmt.Fprintln(w)
	fmt.Fprintln(w, s.Bold(title))
	fmt.Fprintln(w, s.Dim(strings.Repeat("-", len(title))))
}

// Wrap breaks text at width columns on word boundaries and indents every line
// after the first.
//
// width applies to the text, not to the finished line: a continuation line is
// indent + width wide. A single word longer than width is never split, so it
// overhangs rather than being broken mid-token.
func Wrap(text, indent string, width int) string {
	words := strings.Fields(text)
	if len(words) == 0 {
		return ""
	}
	var b strings.Builder
	line := words[0]
	for _, word := range words[1:] {
		if len(line)+1+len(word) > width {
			b.WriteString(line)
			b.WriteByte('\n')
			b.WriteString(indent)
			line = word
			continue
		}
		line += " " + word
	}
	b.WriteString(line)
	return b.String()
}
