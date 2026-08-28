package cas

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"strconv"
	"strings"
	"time"
)

// Index record framing: a 4 byte big endian payload length, a 4 byte big
// endian CRC-32 of the payload, then the payload. Fields inside the payload
// are separated by 0x1f, which cannot occur in a package name, version or npm
// account name.
const (
	recordHeaderSize = 8
	fieldSep         = "\x1f"
	listSep          = ","
	maxRecordSize    = 1 << 16
	recordFields     = 7
)

func encodeRecord(e Entry) ([]byte, error) {
	fields := []string{
		e.Name,
		e.Version,
		e.Digest,
		e.Publisher,
		strconv.FormatInt(e.Published.UTC().UnixNano(), 10),
		strconv.FormatInt(e.UnpackedSize, 10),
		strings.Join(e.InstallScripts, listSep),
	}
	for i, f := range fields {
		if strings.Contains(f, fieldSep) {
			return nil, fmt.Errorf("cas: index field %d of %s contains the record separator", i, e.Key())
		}
	}
	payload := []byte(strings.Join(fields, fieldSep))
	if len(payload) > maxRecordSize {
		return nil, fmt.Errorf("cas: index record for %s is %d bytes, limit is %d", e.Key(), len(payload), maxRecordSize)
	}
	buf := make([]byte, recordHeaderSize+len(payload))
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(payload)))
	binary.BigEndian.PutUint32(buf[4:8], crc32.ChecksumIEEE(payload))
	copy(buf[recordHeaderSize:], payload)
	return buf, nil
}

func decodeRecord(payload []byte) (Entry, error) {
	fields := strings.Split(string(payload), fieldSep)
	if len(fields) != recordFields {
		return Entry{}, fmt.Errorf("record has %d fields, want %d", len(fields), recordFields)
	}
	nanos, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil {
		return Entry{}, fmt.Errorf("publish time %q: %w", fields[4], err)
	}
	size, err := strconv.ParseInt(fields[5], 10, 64)
	if err != nil {
		return Entry{}, fmt.Errorf("unpacked size %q: %w", fields[5], err)
	}
	e := Entry{
		Name:         fields[0],
		Version:      fields[1],
		Digest:       fields[2],
		Publisher:    fields[3],
		Published:    time.Unix(0, nanos).UTC(),
		UnpackedSize: size,
	}
	if fields[6] != "" {
		e.InstallScripts = strings.Split(fields[6], listSep)
	}
	return e, nil
}

// replay rebuilds the in memory index from the log, cutting the file back to
// the last record that was written whole.
func (s *Store) replay() error {
	data, err := os.ReadFile(s.indexPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("cas: read index: %w", err)
	}
	var good int64
	for off := 0; off < len(data); {
		if len(data)-off < recordHeaderSize {
			break
		}
		n := int(binary.BigEndian.Uint32(data[off : off+4]))
		want := binary.BigEndian.Uint32(data[off+4 : off+8])
		if n == 0 || n > maxRecordSize || len(data)-off-recordHeaderSize < n {
			break
		}
		payload := data[off+recordHeaderSize : off+recordHeaderSize+n]
		if crc32.ChecksumIEEE(payload) != want {
			break
		}
		e, err := decodeRecord(payload)
		if err != nil {
			break
		}
		s.entries[e.Key()] = e
		off += recordHeaderSize + n
		good = int64(off)
	}
	s.logSize = good
	if good == int64(len(data)) {
		return nil
	}
	if err := os.Truncate(s.indexPath(), good); err != nil {
		return fmt.Errorf("cas: truncate index to %d bytes: %w", good, err)
	}
	s.TruncatedAt = good
	return nil
}
