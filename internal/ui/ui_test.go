package ui

import (
	"bytes"
	"strings"
	"testing"
)

func TestWrap(t *testing.T) {
	tests := []struct {
		name   string
		text   string
		indent string
		width  int
		want   string
	}{
		{"empty", "", "", 20, ""},
		{"whitespace only", "   \n\t ", "", 20, ""},
		{"fits on one line", "short enough", "", 20, "short enough"},
		{"breaks on the word boundary", "one two three four", "", 7, "one two\nthree\nfour"},
		{"indents every line after the first", "one two three", "..", 7, "one two\n..three"},
		{
			"a word longer than the width is not split",
			"a supercalifragilistic b",
			"", 5,
			"a\nsupercalifragilistic\nb",
		},
		{"collapses runs of whitespace", "one   two\n\nthree", "", 40, "one two three"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Wrap(tt.text, tt.indent, tt.width); got != tt.want {
				t.Errorf("Wrap(%q, %q, %d)\n got %q\nwant %q",
					tt.text, tt.indent, tt.width, got, tt.want)
			}
		})
	}
}

// Wrapping is what keeps a long block reason readable in a terminal. width
// applies to the text rather than to the finished line, so the indent is
// stripped before measuring; see the note on Wrap.
func TestWrapRespectsWidth(t *testing.T) {
	const (
		width  = 40
		indent = "  "
	)
	text := "blocked evil-pkg@1.0.0: rule install-scripts. package.json declares " +
		"postinstall: node ./install.js. npm runs that as your user during install."

	for _, line := range strings.Split(Wrap(text, indent, width), "\n") {
		body := strings.TrimPrefix(line, indent)
		if len(body) > width && len(strings.Fields(body)) > 1 {
			t.Errorf("line exceeds width %d with room to break: %q", width, body)
		}
	}
}

// A non-terminal writer must never receive escape sequences, otherwise piping a
// report into a file fills it with control characters.
func TestStyleIsPlainForNonTerminals(t *testing.T) {
	var buf bytes.Buffer
	s := New(&buf)

	for name, got := range map[string]string{
		"Bold":   s.Bold("x"),
		"Dim":    s.Dim("x"),
		"Red":    s.Red("x"),
		"Yellow": s.Yellow("x"),
		"Green":  s.Green("x"),
	} {
		if got != "x" {
			t.Errorf("%s on a non-terminal returned %q, want %q", name, got, "x")
		}
	}

	s.Heading(&buf, "title")
	if strings.Contains(buf.String(), "\x1b[") {
		t.Errorf("Heading wrote escape sequences to a non-terminal: %q", buf.String())
	}
	if !strings.Contains(buf.String(), "title") {
		t.Error("Heading did not write the title")
	}
}
