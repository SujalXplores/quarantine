// Package policy holds the rules quarantine enforces and the decisions they
// produce. Every decision carries the reason string the user will read.
package policy

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"quarantine/internal/cas"
	"quarantine/internal/config"
	"quarantine/internal/tarball"
)

// Rule is the stable identifier of a policy rule.
type Rule string

// The rules quarantine enforces.
const (
	RuleCooldown       Rule = "cooldown"
	RuleInstallScripts Rule = "install-scripts"
	RuleIntegrity      Rule = "integrity"
	RuleNewPublisher   Rule = "new-publisher"
	RuleTrivial        Rule = "trivial"
	RuleDeny           Rule = "deny"
	RuleAllow          Rule = "allow"
)

// Action is what a rule decided to do.
type Action int

const (
	// Pass means the rule looked and found nothing.
	Pass Action = iota
	// Flag means the rule fired but the install continues.
	Flag
	// Block means the install fails.
	Block
)

// String returns the word used in reason strings and reports.
func (a Action) String() string {
	switch a {
	case Block:
		return "blocked"
	case Flag:
		return "flagged"
	}
	return "allowed"
}

// Decision is one rule's verdict on one package version.
type Decision struct {
	Rule    Rule
	Action  Action
	Package string
	Version string
	Value   string
	Reason  string
}

// String returns the reason, which is what every command prints.
func (d Decision) String() string { return d.Reason }

// History is the locally recorded state the publisher and integrity rules
// compare against.
type History interface {
	Publishers(pkg string) []string
	Lookup(name, version string) (cas.Entry, bool)
}

// Engine evaluates the configured rules. It holds no mutable state of its own.
type Engine struct {
	cfg     config.Config
	history History
	now     func() time.Time
}

// New returns an engine. Passing a nil clock uses time.Now.
func New(cfg config.Config, history History, now func() time.Time) *Engine {
	if now == nil {
		now = time.Now
	}
	return &Engine{cfg: cfg, history: history, now: now}
}

// Config returns the rule set the engine was built with.
func (e *Engine) Config() config.Config { return e.cfg }

// Now returns the engine's current time.
func (e *Engine) Now() time.Time { return e.now().UTC() }

// VersionInput is everything the packument stage knows about one version.
type VersionInput struct {
	Name      string
	Version   string
	Publisher string
	Published time.Time
}

// TarballInput is everything the tarball stage knows once the bytes are in
// memory.
type TarballInput struct {
	Name     string
	Version  string
	Digest   string
	Expected string
	Info     tarball.Info
}

// Exempt reports the allow pattern that exempts name, if any.
func (e *Engine) Exempt(name string) (string, bool) {
	p, ok := e.cfg.Allow.Match(name)
	if !ok {
		return "", false
	}
	return p.String(), true
}

// EvaluateVersion applies the rules that can be judged from the packument
// alone: allow, deny, cooldown and new-publisher.
func (e *Engine) EvaluateVersion(in VersionInput) []Decision {
	if pattern, ok := e.Exempt(in.Name); ok {
		return []Decision{{
			Rule:    RuleAllow,
			Action:  Pass,
			Package: in.Name,
			Version: in.Version,
			Value:   pattern,
			Reason: fmt.Sprintf("allowed %s@%s: rule allow. The name matches allow pattern %q, which exempts it from every rule except integrity. Remove the pattern from allow in quarantine.conf to put this package back under policy.",
				in.Name, in.Version, pattern),
		}}
	}

	var out []Decision
	if matched, ok := e.cfg.Deny.Match(in.Name); ok {
		pattern := matched.String()
		out = append(out, Decision{
			Rule:    RuleDeny,
			Action:  Block,
			Package: in.Name,
			Version: in.Version,
			Value:   pattern,
			Reason: fmt.Sprintf("blocked %s@%s: rule deny. The name matches deny pattern %q. Remove that pattern from deny in quarantine.conf, or add a more specific allow pattern, because allow wins over deny.",
				in.Name, in.Version, pattern),
		})
	}
	if d, ok := e.cooldown(in); ok {
		out = append(out, d)
	}
	if d, ok := e.newPublisher(in); ok {
		out = append(out, d)
	}
	return out
}

func (e *Engine) cooldown(in VersionInput) (Decision, bool) {
	if e.cfg.CooldownHours <= 0 || in.Published.IsZero() {
		return Decision{}, false
	}
	window := time.Duration(e.cfg.CooldownHours) * time.Hour
	age := e.Now().Sub(in.Published)
	if age >= window {
		return Decision{}, false
	}
	remaining := window - age
	return Decision{
		Rule:    RuleCooldown,
		Action:  Block,
		Package: in.Name,
		Version: in.Version,
		Value:   in.Published.Format(time.RFC3339),
		Reason: fmt.Sprintf("blocked %s@%s: rule cooldown. Published %s, which is %s ago, and the cooldown window is %dh. A version this new has had no time to be reported, so a compromised release is still live at this point. Wait %s, lower cooldown_hours in quarantine.conf, or add allow = %s to exempt this package.",
			in.Name, in.Version, in.Published.Format(time.RFC3339), humanDuration(age), e.cfg.CooldownHours, humanDuration(remaining), in.Name),
	}, true
}

func (e *Engine) newPublisher(in VersionInput) (Decision, bool) {
	if e.cfg.NewPublisher == config.ModeOff || in.Publisher == "" || e.history == nil {
		return Decision{}, false
	}
	known := e.history.Publishers(in.Name)
	if len(known) == 0 {
		return Decision{}, false
	}
	for _, p := range known {
		if p == in.Publisher {
			return Decision{}, false
		}
	}
	action := Flag
	if e.cfg.NewPublisher == config.ModeBlock {
		action = Block
	}
	return Decision{
		Rule:    RuleNewPublisher,
		Action:  action,
		Package: in.Name,
		Version: in.Version,
		Value:   in.Publisher,
		Reason: fmt.Sprintf("%s %s@%s: rule new-publisher. Published by %q, an account that has not published %s before. Previously recorded here: %s. A maintainer handover looks exactly like a stolen token, so confirm the change before installing. Set new_publisher = off to stop reporting this, or block to fail on it.",
			action, in.Name, in.Version, in.Publisher, in.Name, strings.Join(known, ", ")),
	}, true
}

// EvaluateTarball applies the rules that need the tarball bytes: integrity,
// install-scripts and trivial. Integrity runs even for allow listed packages,
// because a digest mismatch means the bytes are not the ones that were
// reviewed.
func (e *Engine) EvaluateTarball(in TarballInput) []Decision {
	var out []Decision
	if d, ok := e.integrity(in); ok {
		out = append(out, d)
	}
	if _, exempt := e.Exempt(in.Name); exempt {
		return out
	}
	if d, ok := e.installScripts(in); ok {
		out = append(out, d)
	}
	if d, ok := e.trivial(in); ok {
		out = append(out, d)
	}
	return out
}

func (e *Engine) integrity(in TarballInput) (Decision, bool) {
	if in.Expected != "" && in.Digest != in.Expected {
		wantIntegrity, _ := cas.HexToIntegrity(in.Expected)
		gotIntegrity, _ := cas.HexToIntegrity(in.Digest)
		return Decision{
			Rule:    RuleIntegrity,
			Action:  Block,
			Package: in.Name,
			Version: in.Version,
			Value:   in.Digest,
			Reason: fmt.Sprintf("blocked %s@%s: rule integrity. The bytes hashed to %s but the packument recorded %s. Either the payload changed on the way here or the version was republished over itself. This rule cannot be turned off, not even with allow. Refetch the packument if you believe the registry is right.",
				in.Name, in.Version, shortIntegrity(gotIntegrity), shortIntegrity(wantIntegrity)),
		}, true
	}
	if e.history == nil {
		return Decision{}, false
	}
	prior, ok := e.history.Lookup(in.Name, in.Version)
	if !ok || prior.Digest == "" || prior.Digest == in.Digest {
		return Decision{}, false
	}
	return Decision{
		Rule:    RuleIntegrity,
		Action:  Block,
		Package: in.Name,
		Version: in.Version,
		Value:   in.Digest,
		Reason: fmt.Sprintf("blocked %s@%s: rule integrity. This version is already in the local store as %s and the registry is now serving %s. A published version is supposed to be immutable, so the copy you installed before and the copy you are being handed now are not the same code. This rule cannot be turned off. Inspect both before you delete anything from the cache.",
			in.Name, in.Version, shortHex(prior.Digest), shortHex(in.Digest)),
	}, true
}

func (e *Engine) installScripts(in TarballInput) (Decision, bool) {
	if e.cfg.InstallScripts == config.ModeOff {
		return Decision{}, false
	}
	scripts := in.Info.InstallScripts()
	if len(scripts) == 0 {
		return Decision{}, false
	}
	action := Block
	if e.cfg.InstallScripts == config.ModeFlag {
		action = Flag
	}
	return Decision{
		Rule:    RuleInstallScripts,
		Action:  action,
		Package: in.Name,
		Version: in.Version,
		Value:   strings.Join(scripts, ","),
		Reason: fmt.Sprintf("%s %s@%s: rule install-scripts. package.json declares %s. npm runs that as your user during install, before you have read a line of the package. Set install_scripts = off in quarantine.conf to permit install scripts everywhere, or add allow = %s to exempt this package.",
			action, in.Name, in.Version, in.Info.ScriptSummary(), in.Name),
	}, true
}

func (e *Engine) trivial(in TarballInput) (Decision, bool) {
	if e.cfg.TrivialBytes <= 0 || in.Info.UnpackedSize >= e.cfg.TrivialBytes {
		return Decision{}, false
	}
	return Decision{
		Rule:    RuleTrivial,
		Action:  Flag,
		Package: in.Name,
		Version: in.Version,
		Value:   fmt.Sprintf("%d", in.Info.UnpackedSize),
		Reason: fmt.Sprintf("flagged %s@%s: rule trivial. Unpacked size is %d bytes, under the %d byte threshold. A package this small is usually a placeholder or a typosquat holding a name. Set trivial_bytes = 0 to turn this off, or raise the threshold.",
			in.Name, in.Version, in.Info.UnpackedSize, e.cfg.TrivialBytes),
	}, true
}

// Worst returns the strongest action among the decisions.
func Worst(ds []Decision) Action {
	worst := Pass
	for _, d := range ds {
		if d.Action > worst {
			worst = d.Action
		}
	}
	return worst
}

// Blocking returns the decisions that fail an install.
func Blocking(ds []Decision) []Decision {
	var out []Decision
	for _, d := range ds {
		if d.Action == Block {
			out = append(out, d)
		}
	}
	return out
}

// Reasons joins the reason strings of the given decisions, one per line.
func Reasons(ds []Decision) string {
	lines := make([]string, len(ds))
	for i, d := range ds {
		lines[i] = d.Reason
	}
	return strings.Join(lines, "\n")
}

// SortDecisions orders decisions by package, then version, then rule, so
// reports are stable.
func SortDecisions(ds []Decision) {
	sort.Slice(ds, func(i, j int) bool {
		if ds[i].Package != ds[j].Package {
			return ds[i].Package < ds[j].Package
		}
		if ds[i].Version != ds[j].Version {
			return ds[i].Version < ds[j].Version
		}
		return ds[i].Rule < ds[j].Rule
	})
}

func shortHex(digest string) string {
	if len(digest) <= 16 {
		return digest
	}
	return digest[:16] + "..."
}

func shortIntegrity(integrity string) string {
	alg, b64, ok := strings.Cut(integrity, "-")
	if !ok || len(b64) <= 16 {
		return integrity
	}
	return alg + "-" + b64[:16] + "..."
}

// humanDuration renders a duration the way a person would say it out loud.
func humanDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	hours := int(d.Hours())
	minutes := int(d.Minutes()) % 60
	if hours < 24 {
		if minutes == 0 {
			return fmt.Sprintf("%dh", hours)
		}
		return fmt.Sprintf("%dh%dm", hours, minutes)
	}
	days := hours / 24
	hours %= 24
	if hours == 0 {
		return fmt.Sprintf("%dd", days)
	}
	return fmt.Sprintf("%dd%dh", days, hours)
}
