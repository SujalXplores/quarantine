package cas

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

const (
	crashEnv     = "QUARANTINE_CRASH_DIR"
	crashRecords = 50
)

// TestIndexSurvivesKillMidRecord forks this test binary, lets it append
// crashRecords whole index records followed by a deliberately half written
// one, kills the child without letting it clean up, and asserts the parent can
// replay the index to exactly the records that were completed.
func TestIndexSurvivesKillMidRecord(t *testing.T) {
	if dir := os.Getenv(crashEnv); dir != "" {
		crashChild(dir)
		return
	}

	dir, err := os.MkdirTemp("", "quarantine-crash-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	cmd := exec.Command(os.Args[0], "-test.run=TestIndexSurvivesKillMidRecord", "-test.timeout=60s")
	cmd.Env = append(os.Environ(), crashEnv+"="+dir)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	ready := make(chan string, 1)
	go func() {
		scan := bufio.NewScanner(stdout)
		for scan.Scan() {
			if line := scan.Text(); line == "TORN" {
				ready <- line
				return
			}
		}
		close(ready)
	}()

	select {
	case line, ok := <-ready:
		if !ok || line != "TORN" {
			cmd.Process.Kill()
			cmd.Wait()
			t.Fatal("child exited before it reported a torn write")
		}
	case <-time.After(30 * time.Second):
		cmd.Process.Kill()
		cmd.Wait()
		t.Fatal("timed out waiting for the child to report a torn write")
	}

	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill child: %v", err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("child exited cleanly, it was supposed to be killed")
	}

	rec, err := encodeRecord(childEntry(0))
	if err != nil {
		t.Fatal(err)
	}
	wholeLen := int64(crashRecords * len(rec))

	info, err := os.Stat(filepath.Join(dir, "index.log"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() <= wholeLen {
		t.Fatalf("index is %d bytes, expected more than %d so that a torn tail is actually present", info.Size(), wholeLen)
	}

	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open after crash: %v", err)
	}
	defer s.Close()

	if s.TruncatedAt != wholeLen {
		t.Errorf("TruncatedAt = %d, want %d", s.TruncatedAt, wholeLen)
	}
	entries := s.Entries()
	if len(entries) != crashRecords {
		t.Fatalf("replayed %d entries, want %d", len(entries), crashRecords)
	}
	for i, e := range entries {
		want := childEntry(i)
		if e.Key() != want.Key() || e.Digest != want.Digest || e.UnpackedSize != want.UnpackedSize {
			t.Errorf("entry %d = %+v, want %+v", i, e, want)
		}
	}

	if err := s.Record(childEntry(crashRecords)); err != nil {
		t.Fatalf("Record after recovery: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	defer again.Close()
	if again.TruncatedAt != -1 {
		t.Errorf("second Open truncated at %d, the log should be intact", again.TruncatedAt)
	}
	if n := len(again.Entries()); n != crashRecords+1 {
		t.Errorf("entries after recovery = %d, want %d", n, crashRecords+1)
	}
}

// childEntry is the deterministic record the crash child writes at index i.
func childEntry(i int) Entry {
	id := strconv.Itoa(i)
	return Entry{
		Name:         "pkg-" + fmt.Sprintf("%03d", i),
		Version:      "1.0.0",
		Digest:       Digest([]byte("blob-" + id)),
		Publisher:    "release-bot",
		Published:    time.Unix(1700000000, 0).UTC(),
		UnpackedSize: 1024,
	}
}

// crashChild appends whole records, then writes the header and part of the
// payload of one more and stops, so the parent's kill lands inside a record
// rather than between two of them.
func crashChild(dir string) {
	s, err := Open(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "child open:", err)
		os.Exit(2)
	}
	for i := 0; i < crashRecords; i++ {
		if err := s.Record(childEntry(i)); err != nil {
			fmt.Fprintln(os.Stderr, "child record:", err)
			os.Exit(2)
		}
	}
	if err := s.Close(); err != nil {
		fmt.Fprintln(os.Stderr, "child close:", err)
		os.Exit(2)
	}

	rec, err := encodeRecord(childEntry(crashRecords))
	if err != nil {
		fmt.Fprintln(os.Stderr, "child encode:", err)
		os.Exit(2)
	}
	f, err := os.OpenFile(filepath.Join(dir, "index.log"), os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		fmt.Fprintln(os.Stderr, "child reopen:", err)
		os.Exit(2)
	}
	half := recordHeaderSize + (len(rec)-recordHeaderSize)/2
	if _, err := f.Write(rec[:half]); err != nil {
		fmt.Fprintln(os.Stderr, "child torn write:", err)
		os.Exit(2)
	}
	if err := f.Sync(); err != nil {
		fmt.Fprintln(os.Stderr, "child sync:", err)
		os.Exit(2)
	}
	fmt.Println("TORN")
	os.Stdout.Sync()
	select {}
}
