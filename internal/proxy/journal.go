package proxy

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"quarantine/internal/policy"
)

// Journal is the decision log: every rule hit and every dist-tag repair, in
// the order the proxy made them.
type Journal struct {
	mu   sync.Mutex
	file *os.File
	echo io.Writer
	now  func() time.Time
}

// OpenJournal appends to path and echoes each line to echo, which may be nil.
func OpenJournal(path string, echo io.Writer) (*Journal, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("proxy: open decision log %s: %w", path, err)
	}
	return &Journal{file: f, echo: echo, now: time.Now}, nil
}

// Record appends one line per decision. Decisions that passed are not logged.
func (j *Journal) Record(ds ...policy.Decision) {
	for _, d := range ds {
		if d.Action == policy.Pass {
			continue
		}
		j.write(fmt.Sprintf("%s\t%s\t%s\t%s@%s\t%s",
			j.stamp(), d.Action, d.Rule, d.Package, d.Version, oneLine(d.Reason)))
	}
}

// Note appends a line that is not a rule decision, such as a dist-tag repair.
func (j *Journal) Note(msg string) {
	j.write(fmt.Sprintf("%s\tnote\t-\t-\t%s", j.stamp(), oneLine(msg)))
}

func (j *Journal) stamp() string { return j.now().UTC().Format(time.RFC3339) }

func (j *Journal) write(line string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file != nil {
		fmt.Fprintln(j.file, line)
	}
	if j.echo != nil {
		fmt.Fprintln(j.echo, line)
	}
}

// Close closes the underlying file.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil {
		return nil
	}
	err := j.file.Close()
	j.file = nil
	if err != nil {
		return fmt.Errorf("proxy: close decision log: %w", err)
	}
	return nil
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }
