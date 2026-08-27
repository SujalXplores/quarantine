// Package config parses the quarantine configuration file, a line based
// key/value format read without encoding/json, flag or text/template.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"quarantine/internal/glob"
)

// Mode is how a rule behaves when it fires.
type Mode int

const (
	// ModeOff disables a rule.
	ModeOff Mode = iota
	// ModeFlag reports a rule hit without failing the install.
	ModeFlag
	// ModeBlock fails the install when a rule hits.
	ModeBlock
)

// String returns the configuration spelling of the mode.
func (m Mode) String() string {
	switch m {
	case ModeBlock:
		return "block"
	case ModeFlag:
		return "flag"
	default:
		return "off"
	}
}

// Config is a fully resolved rule set. The zero value is not usable; call
// Default.
type Config struct {
	Registry       string
	CooldownHours  int
	InstallScripts Mode
	NewPublisher   Mode
	TrivialBytes   int64
	Deny           glob.Set
	Allow          glob.Set
}

// Default returns the built in policy: 72 hour cooldown, install scripts
// blocked, new publishers flagged, trivial packages flagged below 1024 bytes.
func Default() Config {
	return Config{
		Registry:       "https://registry.npmjs.org",
		CooldownHours:  72,
		InstallScripts: ModeBlock,
		NewPublisher:   ModeFlag,
		TrivialBytes:   1024,
	}
}

// Error is a parse failure carrying the position that caused it.
type Error struct {
	File string
	Line int
	Col  int
	Msg  string
}

// Error implements the error interface.
func (e *Error) Error() string {
	return fmt.Sprintf("%s:%d:%d: %s", e.File, e.Line, e.Col, e.Msg)
}

// Load reads and parses the file at path. A missing file is not an error; the
// defaults are returned with ok false.
func Load(path string) (Config, bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Default(), false, nil
		}
		return Default(), false, fmt.Errorf("read config: %w", err)
	}
	cfg, err := Parse(path, string(b))
	if err != nil {
		return Default(), false, err
	}
	return cfg, true, nil
}

var knownKeys = []string{
	"registry",
	"cooldown_hours",
	"install_scripts",
	"new_publisher",
	"trivial_bytes",
	"deny",
	"allow",
}

// Parse reads src as configuration. Unknown keys, duplicate keys and
// unparsable values are errors carrying a line and column.
func Parse(name, src string) (Config, error) {
	cfg := Default()
	seen := map[string]int{}
	for lineNo, raw := range strings.Split(src, "\n") {
		line := lineNo + 1
		text := strings.TrimSuffix(raw, "\r")
		body, ok := stripComment(text)
		if !ok {
			continue
		}
		key, val, kcol, vcol, err := splitAssignment(name, line, body)
		if err != nil {
			return cfg, err
		}
		if key == "" {
			continue
		}
		if prev, dup := seen[key]; dup {
			return cfg, &Error{name, line, kcol, fmt.Sprintf("duplicate key %q, first set on line %d", key, prev)}
		}
		if !known(key) {
			return cfg, &Error{name, line, kcol, fmt.Sprintf("unknown key %q, known keys are %s", key, strings.Join(knownKeys, ", "))}
		}
		seen[key] = line
		if err := assign(&cfg, key, val, name, line, vcol); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

// stripComment removes a trailing comment. A '#' starts a comment only at the
// start of the line or after whitespace, so a '#' inside a value is kept.
func stripComment(s string) (string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] != '#' {
			continue
		}
		if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
			s = s[:i]
			break
		}
	}
	if strings.TrimSpace(s) == "" {
		return "", false
	}
	return s, true
}

func splitAssignment(name string, line int, s string) (key, val string, kcol, vcol int, err error) {
	eq := strings.IndexByte(s, '=')
	if eq < 0 {
		col := 1 + len(s) - len(strings.TrimLeft(s, " \t"))
		return "", "", 0, 0, &Error{name, line, col, "expected key = value, found no '='"}
	}
	rawKey := s[:eq]
	kcol = 1 + len(rawKey) - len(strings.TrimLeft(rawKey, " \t"))
	key = strings.TrimSpace(rawKey)
	if key == "" {
		return "", "", 0, 0, &Error{name, line, 1, "missing key before '='"}
	}
	rawVal := s[eq+1:]
	val = strings.TrimSpace(rawVal)
	if val == "" {
		return "", "", 0, 0, &Error{name, line, eq + 2, fmt.Sprintf("key %q has an empty value", key)}
	}
	vcol = eq + 2 + len(rawVal) - len(strings.TrimLeft(rawVal, " \t"))
	return key, val, kcol, vcol, nil
}

func known(key string) bool {
	for _, k := range knownKeys {
		if k == key {
			return true
		}
	}
	return false
}

func assign(cfg *Config, key, val, name string, line, col int) error {
	switch key {
	case "registry":
		if !strings.HasPrefix(val, "http://") && !strings.HasPrefix(val, "https://") {
			return &Error{name, line, col, fmt.Sprintf("registry %q must start with http:// or https://", val)}
		}
		cfg.Registry = strings.TrimRight(val, "/")
	case "cooldown_hours":
		n, err := parseCount(val)
		if err != nil {
			return &Error{name, line, col, fmt.Sprintf("cooldown_hours: %v", err)}
		}
		cfg.CooldownHours = int(n)
	case "trivial_bytes":
		n, err := parseCount(val)
		if err != nil {
			return &Error{name, line, col, fmt.Sprintf("trivial_bytes: %v", err)}
		}
		cfg.TrivialBytes = n
	case "install_scripts":
		m, err := parseMode(val)
		if err != nil {
			return &Error{name, line, col, fmt.Sprintf("install_scripts: %v", err)}
		}
		cfg.InstallScripts = m
	case "new_publisher":
		m, err := parseMode(val)
		if err != nil {
			return &Error{name, line, col, fmt.Sprintf("new_publisher: %v", err)}
		}
		cfg.NewPublisher = m
	case "deny":
		s, err := glob.CompileSet(val)
		if err != nil {
			return &Error{name, line, col, fmt.Sprintf("deny: %v", err)}
		}
		cfg.Deny = s
	case "allow":
		s, err := glob.CompileSet(val)
		if err != nil {
			return &Error{name, line, col, fmt.Sprintf("allow: %v", err)}
		}
		cfg.Allow = s
	}
	return nil
}

func parseCount(val string) (int64, error) {
	n, err := strconv.ParseInt(val, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%q is not a whole number", val)
	}
	if n < 0 {
		return 0, fmt.Errorf("%d is negative, use 0 to disable the rule", n)
	}
	return n, nil
}

func parseMode(val string) (Mode, error) {
	switch val {
	case "block":
		return ModeBlock, nil
	case "flag":
		return ModeFlag, nil
	case "off", "allow":
		return ModeOff, nil
	}
	return ModeOff, fmt.Errorf("%q is not one of block, flag, off", val)
}
