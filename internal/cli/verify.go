package cli

import (
	"context"
	"fmt"
	"io"
	"text/tabwriter"

	"quarantine/internal/ui"
)

const (
	driftNote = "A blob no longer hashes to the name it is filed under. The store is content " +
		"addressed, so this can only happen if something outside quarantine wrote to it. " +
		"Treat the affected tarballs as unknown code and delete them."

	missingNote = "These versions were installed through this proxy before but their bytes are " +
		"gone. The digest is still recorded, so a refetch that returns different bytes will be " +
		"blocked by the integrity rule."
)

// verify rehashes every blob in the store and reports anything that no longer
// matches the digest it is filed under.
func verify(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	s, _, err := start("verify", args, stdout, stderr, nil)
	if err != nil {
		return err
	}
	defer s.close()

	rep, err := s.store.Verify(ctx)
	if err != nil {
		return err
	}

	st := s.style
	fmt.Fprintf(stdout, "%s %s\n", st.Bold("quarantine verify"), s.store.Root())
	fmt.Fprintf(stdout, "  %d blobs, %d bytes, %d index entries\n",
		rep.Blobs, rep.Bytes, len(s.store.Entries()))
	if s.store.TruncatedAt >= 0 {
		fmt.Fprintf(stdout, "  %s\n", st.Yellow(fmt.Sprintf(
			"the index had a torn tail and was replayed to byte %d", s.store.TruncatedAt)))
	}

	if len(rep.Drift) > 0 {
		st.Heading(stdout, fmt.Sprintf("digest drift (%d)", len(rep.Drift)))
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "FILED UNDER\tACTUALLY HASHES TO")
		for _, d := range rep.Drift {
			fmt.Fprintf(tw, "%s\t%s\n", short(d.Digest), short(d.Actual))
		}
		if err := tw.Flush(); err != nil {
			return fmt.Errorf("write report: %w", err)
		}
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, ui.Wrap(driftNote, "", ui.Width))
	}

	if len(rep.Missing) > 0 {
		st.Heading(stdout, fmt.Sprintf("index entries with no blob (%d)", len(rep.Missing)))
		for _, e := range rep.Missing {
			fmt.Fprintf(stdout, "  %s recorded as %s\n", e.Key(), short(e.Digest))
		}
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, ui.Wrap(missingNote, "", ui.Width))
	}

	fmt.Fprintln(stdout)
	if !rep.OK() {
		fmt.Fprintf(stdout, "%s %d drifted, %d missing\n",
			st.Red("FAIL"), len(rep.Drift), len(rep.Missing))
		return errBlocked
	}
	fmt.Fprintf(stdout, "%s every stored tarball still hashes to its digest\n", st.Green("OK"))
	return nil
}

// short truncates a hex digest to something readable in a report while still
// being long enough to compare by eye.
func short(digest string) string {
	const keep = 24
	if len(digest) <= keep {
		return digest
	}
	return digest[:keep] + "..."
}
