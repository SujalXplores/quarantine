package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"quarantine/internal/policy"
)

// style writes ANSI escapes when the destination is a terminal and the
// environment has not asked for plain output.
type style struct {
	on bool
}

func newStyle(w io.Writer) style {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return style{}
	}
	f, ok := w.(*os.File)
	if !ok {
		return style{}
	}
	info, err := f.Stat()
	if err != nil {
		return style{}
	}
	return style{on: info.Mode()&os.ModeCharDevice != 0}
}

func (s style) wrap(code, text string) string {
	if !s.on {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s style) bold(text string) string   { return s.wrap("1", text) }
func (s style) dim(text string) string    { return s.wrap("2", text) }
func (s style) red(text string) string    { return s.wrap("31", text) }
func (s style) yellow(text string) string { return s.wrap("33", text) }
func (s style) green(text string) string  { return s.wrap("32", text) }

// action colours a verdict word.
func (s style) action(a policy.Action) string {
	switch a {
	case policy.Block:
		return s.red(a.String())
	case policy.Flag:
		return s.yellow(a.String())
	}
	return s.green(a.String())
}

// heading prints a section title.
func (s style) heading(w io.Writer, title string) {
	fmt.Fprintln(w)
	fmt.Fprintln(w, s.bold(title))
	fmt.Fprintln(w, s.dim(strings.Repeat("-", len(title))))
}

// wrapText breaks text at width columns on word boundaries and indents every
// line after the first.
func wrapText(text, indent string, width int) string {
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
