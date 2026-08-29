package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"text/tabwriter"
)

func cmdVerify(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stdout)
	var c common
	c.bind(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}

	s, err := c.open()
	if err != nil {
		return err
	}
	defer s.close()

	st := newStyle(stdout)
	rep, err := s.store.Verify(ctx)
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "%s %s\n", st.bold("quarantine verify"), s.store.Root())
	fmt.Fprintf(stdout, "  %d blobs, %d bytes, %d index entries\n", rep.Blobs, rep.Bytes, len(s.store.Entries()))
	if s.store.TruncatedAt >= 0 {
		fmt.Fprintf(stdout, "  %s\n", st.yellow(fmt.Sprintf("the index had a torn tail and was replayed to byte %d", s.store.TruncatedAt)))
	}

	if len(rep.Drift) > 0 {
		st.heading(stdout, fmt.Sprintf("digest drift (%d)", len(rep.Drift)))
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "FILED UNDER\tACTUALLY HASHES TO")
		for _, d := range rep.Drift {
			fmt.Fprintf(tw, "%s\t%s\n", d.Digest[:24]+"...", d.Actual[:24]+"...")
		}
		if err := tw.Flush(); err != nil {
			return fmt.Errorf("write report: %w", err)
		}
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, wrapText("A blob no longer hashes to the name it is filed under. The store is content addressed, so this can only happen if something outside quarantine wrote to it. Treat the affected tarballs as unknown code and delete them.", "", 96))
	}

	if len(rep.Missing) > 0 {
		st.heading(stdout, fmt.Sprintf("index entries with no blob (%d)", len(rep.Missing)))
		for _, e := range rep.Missing {
			fmt.Fprintf(stdout, "  %s recorded as %s\n", e.Key(), e.Digest[:24]+"...")
		}
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, wrapText("These versions were installed through this proxy before but their bytes are gone. The digest is still recorded, so a refetch that returns different bytes will be blocked by the integrity rule.", "", 96))
	}

	fmt.Fprintln(stdout)
	if !rep.OK() {
		fmt.Fprintf(stdout, "%s %d drifted, %d missing\n", st.red("FAIL"), len(rep.Drift), len(rep.Missing))
		return errBlocked
	}
	fmt.Fprintf(stdout, "%s every stored tarball still hashes to its digest\n", st.green("OK"))
	return nil
}
