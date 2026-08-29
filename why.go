package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"quarantine/internal/cas"
	"quarantine/internal/config"
	"quarantine/internal/policy"
	"quarantine/internal/registry"
	"quarantine/internal/tarball"
)

// allRules is every rule quarantine can report on, in the order why prints
// them.
var allRules = []policy.Rule{
	policy.RuleAllow,
	policy.RuleDeny,
	policy.RuleCooldown,
	policy.RuleNewPublisher,
	policy.RuleIntegrity,
	policy.RuleInstallScripts,
	policy.RuleTrivial,
}

func cmdWhy(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("why", flag.ContinueOnError)
	fs.SetOutput(stdout)
	var c common
	c.bind(fs)
	positional, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(positional) != 1 {
		return fmt.Errorf("why needs one argument in the form <pkg>@<version>, for example: quarantine why evil-pkg@1.0.0")
	}
	name, version, ok := splitSpec(positional[0])
	if !ok {
		return fmt.Errorf("%q is not in the form <pkg>@<version>", fs.Arg(0))
	}

	s, err := c.open()
	if err != nil {
		return err
	}
	defer s.close()

	body, loadErr := s.cache.Load(name)
	err = loadErr
	if err != nil && s.upstream != "" {
		if src, srcErr := s.source(30 * time.Second); srcErr == nil {
			if fetched, fetchErr := src.Packument(ctx, name); fetchErr == nil {
				body, err = fetched, nil
				if saveErr := s.cache.Save(name, body); saveErr != nil {
					return saveErr
				}
			}
		}
	}
	if err != nil {
		return fmt.Errorf("no packument for %s in %s and none could be fetched: %w", name, s.cache.Dir(), err)
	}
	doc, err := registry.Parse(body)
	if err != nil {
		return err
	}
	v, ok := doc.Version(version)
	if !ok {
		return fmt.Errorf("%s@%s is not in the packument, published versions are %s", name, version, strings.Join(doc.Versions(), ", "))
	}
	published, _ := doc.PublishTime(version)

	decisions := s.engine.EvaluateVersion(policy.VersionInput{
		Name: name, Version: version, Publisher: v.Publisher, Published: published,
	})

	var info tarball.Info
	haveTarball := false
	expected := ""
	digest := ""
	if hexDigest, convErr := cas.IntegrityToHex(v.Integrity); convErr == nil {
		expected = hexDigest
	}
	if data, ok := whyTarball(ctx, s, name, version, expected); ok {
		if parsed, err := tarball.Inspect(ctx, data); err == nil {
			info, haveTarball = parsed, true
			digest = cas.Digest(data)
			decisions = append(decisions, s.engine.EvaluateTarball(policy.TarballInput{
				Name: name, Version: version, Digest: digest, Expected: expected, Info: info,
			})...)
		}
	}

	printWhy(stdout, s, name, version, v, published, info, haveTarball, digest, decisions)
	if policy.Worst(decisions) == policy.Block {
		return errBlocked
	}
	return nil
}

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

func printWhy(w io.Writer, s *session, name, version string, v registry.Version, published time.Time, info tarball.Info, haveTarball bool, digest string, decisions []policy.Decision) {
	st := newStyle(w)
	fmt.Fprintf(w, "%s %s@%s\n", st.bold("quarantine why"), name, version)
	fmt.Fprintf(w, "  published    %s\n", stampOrUnknown(published))
	fmt.Fprintf(w, "  publisher    %s\n", orDash(v.Publisher))
	fmt.Fprintf(w, "  integrity    %s\n", orDash(v.Integrity))
	if haveTarball {
		fmt.Fprintf(w, "  local digest %s\n", digest[:32]+"...")
		fmt.Fprintf(w, "  unpacked     %d bytes in %d entries\n", info.UnpackedSize, info.Files)
		fmt.Fprintf(w, "  scripts      %s\n", orDash(info.ScriptSummary()))
	} else {
		fmt.Fprintf(w, "  %s\n", st.dim("no tarball in the store and none could be fetched, so the tarball rules did not run"))
	}
	if known := s.store.Publishers(name); len(known) > 0 {
		fmt.Fprintf(w, "  seen before  %s\n", strings.Join(known, ", "))
	}

	byRule := map[policy.Rule]policy.Decision{}
	for _, d := range decisions {
		if existing, ok := byRule[d.Rule]; ok && existing.Action >= d.Action {
			continue
		}
		byRule[d.Rule] = d
	}

	st.heading(w, "rules")
	for _, rule := range allRules {
		d, fired := byRule[rule]
		if !fired {
			fmt.Fprintf(w, "  %-16s %s  %s\n", rule, st.action(policy.Pass), st.dim(passNote(rule, s, haveTarball)))
			continue
		}
		fmt.Fprintf(w, "  %-16s %s\n", rule, st.action(d.Action))
		fmt.Fprintf(w, "      %s\n", wrapText(d.Reason, "      ", 92))
	}

	fmt.Fprintln(w)
	switch policy.Worst(decisions) {
	case policy.Block:
		fmt.Fprintf(w, "%s %s@%s would not reach node_modules\n", st.red("BLOCKED"), name, version)
	case policy.Flag:
		fmt.Fprintf(w, "%s %s@%s would install, with the notes above\n", st.yellow("FLAGGED"), name, version)
	default:
		fmt.Fprintf(w, "%s %s@%s would install\n", st.green("ALLOWED"), name, version)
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
