package cas

import (
	"context"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openStore(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open(%s): %v", dir, err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestPutGetRoundTrip(t *testing.T) {
	s := openStore(t, t.TempDir())
	ctx := context.Background()
	data := []byte("a tarball, more or less")
	digest, err := s.Put(ctx, data)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if digest != Digest(data) {
		t.Errorf("Put returned %s, want %s", digest, Digest(data))
	}
	if !s.Has(digest) {
		t.Error("Has = false after Put")
	}
	got, err := s.Get(ctx, digest)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got) != string(data) {
		t.Errorf("Get = %q, want %q", got, data)
	}
	shard := filepath.Join(s.Root(), "blobs", digest[0:2], digest[2:4], digest)
	if _, err := os.Stat(shard); err != nil {
		t.Errorf("blob not at sharded path %s: %v", shard, err)
	}
}

func TestPutIsIdempotent(t *testing.T) {
	s := openStore(t, t.TempDir())
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := s.Put(ctx, []byte("same")); err != nil {
			t.Fatalf("Put %d: %v", i, err)
		}
	}
	rep, err := s.Verify(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Blobs != 1 {
		t.Errorf("Blobs = %d, want 1", rep.Blobs)
	}
}

func TestPutHonoursCancellation(t *testing.T) {
	s := openStore(t, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Put(ctx, []byte("x")); err == nil {
		t.Error("Put = nil error on a cancelled context")
	}
	if _, err := s.Get(ctx, Digest([]byte("x"))); err == nil {
		t.Error("Get = nil error on a cancelled context")
	}
}

func TestGetRejectsMalformedDigest(t *testing.T) {
	s := openStore(t, t.TempDir())
	if _, err := s.Get(context.Background(), "not-a-digest"); err == nil {
		t.Error("Get = nil error for a malformed digest")
	}
	if s.Has("nope") {
		t.Error("Has = true for a malformed digest")
	}
}

func sampleEntry(name, version string) Entry {
	return Entry{
		Name:           name,
		Version:        version,
		Digest:         Digest([]byte(name + version)),
		Publisher:      "release-bot",
		Published:      time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC),
		UnpackedSize:   4096,
		InstallScripts: []string{"postinstall"},
	}
}

func TestIndexRoundTripsAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir)
	want := sampleEntry("safe-pkg", "1.0.0")
	if err := s.Record(want); err != nil {
		t.Fatalf("Record: %v", err)
	}
	if err := s.Record(sampleEntry("evil-pkg", "1.0.0")); err != nil {
		t.Fatalf("Record: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened := openStore(t, dir)
	if reopened.TruncatedAt != -1 {
		t.Errorf("TruncatedAt = %d, want -1 for an intact log", reopened.TruncatedAt)
	}
	got, ok := reopened.Lookup("safe-pkg", "1.0.0")
	if !ok {
		t.Fatal("Lookup = false after reopen")
	}
	if got.Digest != want.Digest || got.Publisher != want.Publisher || got.UnpackedSize != want.UnpackedSize {
		t.Errorf("entry = %+v, want %+v", got, want)
	}
	if !got.Published.Equal(want.Published) {
		t.Errorf("Published = %v, want %v", got.Published, want.Published)
	}
	if len(got.InstallScripts) != 1 || got.InstallScripts[0] != "postinstall" {
		t.Errorf("InstallScripts = %v", got.InstallScripts)
	}
	if n := len(reopened.Entries()); n != 2 {
		t.Errorf("Entries = %d, want 2", n)
	}
}

func TestEntriesAreSorted(t *testing.T) {
	s := openStore(t, t.TempDir())
	for _, e := range []Entry{
		sampleEntry("zeta", "1.0.0"),
		sampleEntry("alpha", "2.0.0"),
		sampleEntry("alpha", "1.0.0"),
	} {
		if err := s.Record(e); err != nil {
			t.Fatal(err)
		}
	}
	got := s.Entries()
	want := []string{"alpha@1.0.0", "alpha@2.0.0", "zeta@1.0.0"}
	for i, w := range want {
		if got[i].Key() != w {
			t.Errorf("Entries[%d] = %s, want %s", i, got[i].Key(), w)
		}
	}
}

func TestPublishers(t *testing.T) {
	s := openStore(t, t.TempDir())
	a := sampleEntry("pkg", "1.0.0")
	a.Publisher = "maintainer"
	b := sampleEntry("pkg", "1.0.1")
	b.Publisher = "attacker"
	c := sampleEntry("other", "1.0.0")
	c.Publisher = "someone-else"
	for _, e := range []Entry{a, b, c} {
		if err := s.Record(e); err != nil {
			t.Fatal(err)
		}
	}
	got := s.Publishers("pkg")
	if len(got) != 2 || got[0] != "attacker" || got[1] != "maintainer" {
		t.Errorf("Publishers = %v", got)
	}
	if n := len(s.Publishers("unseen")); n != 0 {
		t.Errorf("Publishers(unseen) = %d entries", n)
	}
}

func TestRecordRejectsSeparatorInField(t *testing.T) {
	s := openStore(t, t.TempDir())
	e := sampleEntry("bad"+fieldSep+"name", "1.0.0")
	if err := s.Record(e); err == nil {
		t.Error("Record = nil error for a field containing the separator")
	}
}

func TestIndexReplayTruncatesCorruptTail(t *testing.T) {
	good := sampleEntry("safe-pkg", "1.0.0")
	rec, err := encodeRecord(good)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		tail []byte
	}{
		{"short header", []byte{0, 0, 1}},
		{"truncated payload", append(append([]byte{}, rec[:recordHeaderSize]...), rec[recordHeaderSize:recordHeaderSize+3]...)},
		{"bad checksum", corruptCRC(rec)},
		{"zero length", []byte{0, 0, 0, 0, 0, 0, 0, 0}},
		{"absurd length", []byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0}},
		{"undecodable payload", framed([]byte("only one field"))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "index.log")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			body := append(append([]byte{}, rec...), c.tail...)
			if err := os.WriteFile(path, body, 0o644); err != nil {
				t.Fatal(err)
			}
			s := openStore(t, dir)
			if _, ok := s.Lookup("safe-pkg", "1.0.0"); !ok {
				t.Fatal("the intact leading record was lost")
			}
			if n := len(s.Entries()); n != 1 {
				t.Fatalf("Entries = %d, want 1", n)
			}
			if s.TruncatedAt != int64(len(rec)) {
				t.Errorf("TruncatedAt = %d, want %d", s.TruncatedAt, len(rec))
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Size() != int64(len(rec)) {
				t.Errorf("index size = %d, want %d", info.Size(), len(rec))
			}
			if err := s.Record(sampleEntry("second", "1.0.0")); err != nil {
				t.Fatalf("Record after truncation: %v", err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			again := openStore(t, dir)
			if again.TruncatedAt != -1 {
				t.Errorf("second open truncated again at %d", again.TruncatedAt)
			}
			if n := len(again.Entries()); n != 2 {
				t.Errorf("Entries after append = %d, want 2", n)
			}
		})
	}
}

func corruptCRC(rec []byte) []byte {
	out := append([]byte{}, rec...)
	out[4] ^= 0xff
	return out
}

func framed(payload []byte) []byte {
	buf := make([]byte, recordHeaderSize+len(payload))
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(payload)))
	binary.BigEndian.PutUint32(buf[4:8], crc32.ChecksumIEEE(payload))
	copy(buf[recordHeaderSize:], payload)
	return buf
}

func TestIntegrityConversion(t *testing.T) {
	data := []byte("tarball bytes")
	digest := Digest(data)
	integrity, err := HexToIntegrity(digest)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(integrity, "sha512-") {
		t.Errorf("integrity = %q", integrity)
	}
	back, err := IntegrityToHex(integrity)
	if err != nil {
		t.Fatal(err)
	}
	if back != digest {
		t.Errorf("round trip = %s, want %s", back, digest)
	}
}

func TestIntegrityErrors(t *testing.T) {
	cases := []string{
		"",
		"deadbeef",
		"sha1-abcd",
		"sha512-!!!notbase64!!!",
		"sha512-YWJj",
	}
	for _, in := range cases {
		if got, err := IntegrityToHex(in); err == nil {
			t.Errorf("IntegrityToHex(%q) = %q, want error", in, got)
		}
	}
}

func TestVerifyDetectsDriftAndMissingBlobs(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir)
	ctx := context.Background()

	data := []byte("honest bytes")
	digest, err := s.Put(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Record(Entry{Name: "pkg", Version: "1.0.0", Digest: digest}); err != nil {
		t.Fatal(err)
	}
	if err := s.Record(Entry{Name: "gone", Version: "1.0.0", Digest: Digest([]byte("never stored"))}); err != nil {
		t.Fatal(err)
	}

	rep, err := s.Verify(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Drift) != 0 {
		t.Errorf("Drift = %v on a clean store", rep.Drift)
	}
	if len(rep.Missing) != 1 || rep.Missing[0].Name != "gone" {
		t.Errorf("Missing = %v", rep.Missing)
	}
	if rep.OK() {
		t.Error("OK = true with a missing blob")
	}

	path := filepath.Join(dir, "blobs", digest[0:2], digest[2:4], digest)
	if err := os.WriteFile(path, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err = s.Verify(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Drift) != 1 || rep.Drift[0].Digest != digest {
		t.Fatalf("Drift = %v, want one entry for %s", rep.Drift, digest)
	}
	if rep.Drift[0].Actual != Digest([]byte("tampered")) {
		t.Errorf("Actual = %s", rep.Drift[0].Actual)
	}
}

func TestVerifyOnEmptyStore(t *testing.T) {
	s := openStore(t, t.TempDir())
	rep, err := s.Verify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || rep.Blobs != 0 {
		t.Errorf("report = %+v", rep)
	}
}

func TestRecordAfterCloseFails(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Record(sampleEntry("pkg", "1.0.0")); err == nil {
		t.Error("Record = nil error after Close")
	}
	if err := s.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}
