package cli

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"quarantine/internal/policy"
	"quarantine/internal/ui"
)

// printAudit writes the audit report and returns errBlocked if anything was
// blocked, so the caller's exit code says whether CI should stop.
func printAudit(w io.Writer, st ui.Style, dir, upstream string, t *tree) error {
	direct, transitive := 0, 0
	for _, n := range t.nodes {
		if n.depth == 1 {
			direct++
			continue
		}
		transitive++
	}

	fmt.Fprintf(w, "%s %s\n", st.Bold("quarantine audit"), dir)
	fmt.Fprintf(w, "  upstream %s\n", upstream)
	fmt.Fprintf(w, "  %d packages resolved: %d direct, %d transitive\n",
		len(t.nodes), direct, transitive)
	if len(t.deepest) > 0 {
		fmt.Fprintf(w, "  deepest path (%d): %s\n", len(t.deepest), strings.Join(t.deepest, " -> "))
	}

	blocked, flagged := partition(t.nodes)

	if err := printTree(w, st, t); err != nil {
		return err
	}
	printDecisions(w, st, "blocked", st.Red("x"), blocked)
	printDecisions(w, st, "flagged", st.Yellow("!"), flagged)

	if len(t.cooldown) > 0 {
		st.Heading(w, fmt.Sprintf("newest version inside the cooldown window (%d)", len(t.cooldown)))
		for _, c := range t.cooldown {
			fmt.Fprintf(w, "  %s@%s published %s\n",
				c.name, c.newest, c.published.Format(time.RFC3339))
		}
	}
	if len(t.unresolved) > 0 {
		st.Heading(w, fmt.Sprintf("not resolved (%d)", len(t.unresolved)))
		for _, u := range t.unresolved {
			fmt.Fprintf(w, "  %s\n", u)
		}
	}

	fmt.Fprintln(w)
	if n := unevaluated(t.nodes); n > 0 {
		fmt.Fprintf(w, "%s\n", st.Dim(fmt.Sprintf(
			"%d packages had no tarball in the store or upstream, so install-scripts and trivial did not run on them", n)))
	}
	if len(blocked) > 0 {
		fmt.Fprintf(w, "%s %d hard blocks\n", st.Red("FAIL"), len(blocked))
		return errBlocked
	}
	fmt.Fprintf(w, "%s no hard blocks\n", st.Green("OK"))
	return nil
}

// partition splits every decision in the tree into blocks and flags, sorted.
func partition(nodes []resolved) (blocked, flagged []policy.Decision) {
	for _, n := range nodes {
		for _, d := range n.decisions {
			switch d.Action {
			case policy.Block:
				blocked = append(blocked, d)
			case policy.Flag:
				flagged = append(flagged, d)
			}
		}
	}
	policy.SortDecisions(blocked)
	policy.SortDecisions(flagged)
	return blocked, flagged
}

// unevaluated counts nodes whose tarball rules could not run.
func unevaluated(nodes []resolved) int {
	n := 0
	for _, node := range nodes {
		if !node.evaluated {
			n++
		}
	}
	return n
}

func printTree(w io.Writer, st ui.Style, t *tree) error {
	st.Heading(w, "resolved tree")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PACKAGE\tDEPTH\tUNPACKED\tVERDICT\tRULES")
	for _, n := range t.nodes {
		size := fmt.Sprintf("%d", n.size)
		if !n.evaluated {
			size += " (packument)"
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\n",
			n.key(), n.depth, size, st.Action(policy.Worst(n.decisions)), ruleList(n.decisions))
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return nil
}

// printDecisions writes one titled section of wrapped reasons, or nothing when
// the section is empty.
func printDecisions(w io.Writer, st ui.Style, title, marker string, ds []policy.Decision) {
	if len(ds) == 0 {
		return
	}
	st.Heading(w, fmt.Sprintf("%s (%d)", title, len(ds)))
	for _, d := range ds {
		fmt.Fprintf(w, "%s %s\n", marker, ui.Wrap(d.Reason, "  ", ui.Width))
		fmt.Fprintln(w)
	}
}

// ruleList names the rules that had something to say about one package.
func ruleList(ds []policy.Decision) string {
	var out []string
	for _, d := range ds {
		if d.Action == policy.Pass {
			continue
		}
		out = append(out, string(d.Rule))
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}
