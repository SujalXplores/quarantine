package tarball

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"sort"
	"time"
)

// File is one regular file to place inside a built archive.
type File struct {
	Path string
	Body string
}

// Build writes a gzipped tar holding files under the given root directory. It
// is deterministic: entry order is sorted and every timestamp is fixed, so the
// same input always produces the same bytes.
func Build(root string, files []File) ([]byte, error) {
	sorted := append([]File(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })

	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, fmt.Errorf("tarball: gzip writer: %w", err)
	}
	tw := tar.NewWriter(zw)
	epoch := time.Unix(0, 0).UTC()
	for _, f := range sorted {
		hdr := &tar.Header{
			Name:     root + "/" + f.Path,
			Mode:     0o644,
			Size:     int64(len(f.Body)),
			Typeflag: tar.TypeReg,
			ModTime:  epoch,
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("tarball: write header %s: %w", hdr.Name, err)
		}
		if _, err := tw.Write([]byte(f.Body)); err != nil {
			return nil, fmt.Errorf("tarball: write body %s: %w", hdr.Name, err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("tarball: close tar: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("tarball: close gzip: %w", err)
	}
	return buf.Bytes(), nil
}
