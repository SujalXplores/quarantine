package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"quarantine/internal/cas"
	"quarantine/internal/config"
	"quarantine/internal/policy"
	"quarantine/internal/registry"
	"quarantine/internal/tarball"
	"quarantine/internal/ui"
)

// allRules is every rule quarantine can report on, in the order why prints
// them. A rule that stayed quiet because it is switched off and a rule that
// stayed quiet because it looked and found nothing are different answers, so
// both are printed.
var allRules = []policy.Rule{
	policy.RuleAllow,
	policy.RuleDeny,
	policy.RuleCooldown,
	policy.RuleNewPublisher,
	policy.RuleIntegrity,
	policy.RuleInstallScripts,
	policy.RuleTrivial,
}

// whyFacts is everything gathered about one version before anything is printed.
type whyFacts struct {
	name      string
	version   string
	meta      registry.Version
	published time.Time

	// haveTarball reports whether the bytes were reachable. Without them the
	// tarball rules cannot run, and the report says so rather than implying
	// they passed.
	haveTarball bool
	info        tarball.Info
	digest      string

	decisions []policy.Decision
}

// why explains every rule's verdict for a single package version, including
// the rules that had nothing to say.
func why(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	s, positional, err := start("why", args, stdout, stderr, nil)
	if err != nil {
		return err
	}
	defer s.close()

	if len(positional) != 1 {
		return fmt.Errorf("why needs one argument in the form <pkg>@<version>, " +
			"for example: quarantine why evil-pkg@1.0.0")
	}
	name, version, ok := splitSpec(positional[0])
	if !ok {
		return fmt.Errorf("%q is not in the form <pkg>@<version>", positional[0])
	}

	facts, err := gatherWhy(ctx, s, name, version)
	if err != nil {
		return err
	}

	printWhy(stdout, s, facts)
	if policy.Worst(facts.decisions) == policy.Block {
		return errBlocked
	}
	return nil
}

// gatherWhy loads the packument, evaluates the version rules, and evaluates the
// tarball rules too if the bytes can be reached.
func gatherWhy(ctx context.Context, s *session, name, version string) (whyFacts, error) {
	body, err := s.packument(ctx, name)
	if err != nil {
		return whyFacts{}, err
	}
	doc, err := registry.Parse(body)
	if err != nil {
		return whyFacts{}, err
	}
	meta, ok := doc.Version(version)
	if !ok {
		return whyFacts{}, fmt.Errorf("%s@%s is not in the packument, published versions are %s",
			name, version, strings.Join(doc.Versions(), ", "))
	}
	published, _ := doc.PublishTime(version)

	f := whyFacts{name: name, version: version, meta: meta, published: published}
	f.decisions = s.engine.EvaluateVersion(policy.VersionInput{
		Name: name, Version: version, Publisher: meta.Publisher, Published: published,
	})

	expected := ""
	if hexDigest, err := cas.IntegrityToHex(meta.Integrity); err == nil {
		expected = hexDigest
	}
	data, ok := whyTarball(ctx, s, name, version, expected)
	if !ok {
		return f, nil
	}
	info, err := tarball.Inspect(ctx, data)
	if err != nil {
		return f, nil
	}

	f.haveTarball, f.info, f.digest = true, info, cas.Digest(data)
	f.decisions = append(f.decisions, s.engine.EvaluateTarball(policy.TarballInput{
		Name: name, Version: version, Digest: f.digest, Expected: expected, Info: info,
	})...)
	return f, nil
}

// packument reads a packument from the cache, falling back to the upstream and
// caching what it fetches.
func (s *session) packument(ctx context.Context, name string) ([]byte, error) {
	body, err := s.cache.Load(name)
	if err == nil {
		return body, nil
	}
	if s.upstream == "" {
		return nil, fmt.Errorf("no packument for %s in %s and no upstream is set: %w",
			name, s.cache.Dir(), err)
	}

	src, srcErr := s.source(30 * time.Second)
	if srcErr != nil {
		return nil, fmt.Errorf("no packument for %s in %s and none could be fetched: %w",
			name, s.cache.Dir(), err)
	}
	fetched, fetchErr := src.Packument(ctx, name)
	if fetchErr != nil {
		return nil, fmt.Errorf("no packument for %s in %s and none could be fetched: %w",
			name, s.cache.Dir(), fetchErr)
	}
	if saveErr := s.cache.Save(name, fetched); saveErr != nil {
		return nil, saveErr
	}
	return fetched, nil
}

// whyTarball prefers the local store, then the upstream. why never writes to
// the store.
func whyTarball(ctx context.Context, s *session, name, version, expected string) ([]byte, bool) {
	if expected != "" && s.store.Has(expected) {
		if data, err := s.store.Get(ctx, expected); err == nil {
			return data, true
		}
	}
	if s.upstream == "" {
		return nil, false
	}
	src, err := s.source(30 * time.Second)
	if err != nil {
		return nil, false
	}
	data, err := src.Tarball(ctx, name, version, "")
	if err != nil {
		return nil, false
	}
	return data, true
}

// splitSpec parses "<pkg>@<version>", splitting on the last @ so that scoped
// names such as @myorg/pkg@1.0.0 work.
func splitSpec(spec string) (name, version string, ok bool) {
	at := strings.LastIndexByte(spec, '@')
	if at <= 0 {
		return "", "", false
	}
	name, version = spec[:at], spec[at+1:]
	if name == "" || version == "" {
		return "", "", false
	}
	return name, version, true
}

func printWhy(w io.Writer, s *session, f whyFacts) {
	st := s.style
	fmt.Fprintf(w, "%s %s@%s\n", st.Bold("quarantine why"), f.name, f.version)
	fmt.Fprintf(w, "  published    %s\n", stampOrUnknown(f.published))
	fmt.Fprintf(w, "  publisher    %s\n", orDash(f.meta.Publisher))
	fmt.Fprintf(w, "  integrity    %s\n", orDash(f.meta.Integrity))
	if f.haveTarball {
		fmt.Fprintf(w, "  local digest %s...\n", f.digest[:32])
		fmt.Fprintf(w, "  unpacked     %d bytes in %d entries\n", f.info.UnpackedSize, f.info.Files)
		fmt.Fprintf(w, "  scripts      %s\n", orDash(f.info.ScriptSummary()))
	} else {
		fmt.Fprintf(w, "  %s\n", st.Dim(
			"no tarball in the store and none could be fetched, so the tarball rules did not run"))
	}
	if known := s.store.Publishers(f.name); len(known) > 0 {
		fmt.Fprintf(w, "  seen before  %s\n", strings.Join(known, ", "))
	}

	// Keep the loudest decision per rule, so a rule that both flagged and
	// blocked is reported as blocked.
	byRule := map[policy.Rule]policy.Decision{}
	for _, d := range f.decisions {
		if existing, ok := byRule[d.Rule]; ok && existing.Action >= d.Action {
			continue
		}
		byRule[d.Rule] = d
	}

	st.Heading(w, "rules")
	for _, rule := range allRules {
		d, fired := byRule[rule]
		if !fired {
			fmt.Fprintf(w, "  %-16s %s  %s\n",
				rule, st.Action(policy.Pass), st.Dim(passNote(rule, s, f.haveTarball)))
			continue
		}
		fmt.Fprintf(w, "  %-16s %s\n", rule, st.Action(d.Action))
		fmt.Fprintf(w, "      %s\n", ui.Wrap(d.Reason, "      ", 92))
	}

	fmt.Fprintln(w)
	switch policy.Worst(f.decisions) {
	case policy.Block:
		fmt.Fprintf(w, "%s %s@%s would not reach node_modules\n",
			st.Red("BLOCKED"), f.name, f.version)
	case policy.Flag:
		fmt.Fprintf(w, "%s %s@%s would install, with the notes above\n",
			st.Yellow("FLAGGED"), f.name, f.version)
	default:
		fmt.Fprintf(w, "%s %s@%s would install\n", st.Green("ALLOWED"), f.name, f.version)
	}
}

// passNote explains why a rule had nothing to say, which is as useful as the
// rules that fired.
func passNote(rule policy.Rule, s *session, haveTarball bool) string {
	cfg := s.cfg
	switch rule {
	case policy.RuleAllow:
		if cfg.Allow.Len() == 0 {
			return "the allow list is empty"
		}
		return "no allow pattern matches this name"
	case policy.RuleDeny:
		if cfg.Deny.Len() == 0 {
			return "the deny list is empty"
		}
		return "no deny pattern matches this name"
	case policy.RuleCooldown:
		if cfg.CooldownHours <= 0 {
			return "cooldown_hours is 0, the rule is off"
		}
		return fmt.Sprintf("published more than %dh ago", cfg.CooldownHours)
	case policy.RuleNewPublisher:
		if cfg.NewPublisher == config.ModeOff {
			return "new_publisher is off"
		}
		return "the publisher is already recorded for this package, or nothing is recorded yet"
	case policy.RuleIntegrity:
		if !haveTarball {
			return "no bytes to hash"
		}
		return "the bytes match the packument and the recorded digest"
	case policy.RuleInstallScripts:
		if !haveTarball {
			return "no tarball to read"
		}
		if cfg.InstallScripts == config.ModeOff {
			return "install_scripts is off"
		}
		return "no preinstall, install or postinstall in package.json"
	case policy.RuleTrivial:
		if !haveTarball {
			return "no tarball to measure"
		}
		if cfg.TrivialBytes <= 0 {
			return "trivial_bytes is 0, the rule is off"
		}
		return fmt.Sprintf("unpacked size is at or above %d bytes", cfg.TrivialBytes)
	}
	return ""
}

func stampOrUnknown(t time.Time) string {
	if t.IsZero() {
		return "unknown, the packument has no time entry"
	}
	return t.Format(time.RFC3339)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
