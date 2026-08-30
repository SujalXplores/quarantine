package cli

import (
	"flag"
	"io"
	"path/filepath"
	"time"

	"quarantine/internal/cas"
	"quarantine/internal/config"
	"quarantine/internal/policy"
	"quarantine/internal/registry"
	"quarantine/internal/ui"
)

// baseFlags are the three flags every subcommand accepts.
type baseFlags struct {
	configPath string
	cacheDir   string
	upstream   string
}

func (b *baseFlags) bind(fs *flag.FlagSet) {
	fs.StringVar(&b.configPath, "config", "quarantine.conf", "configuration file")
	fs.StringVar(&b.cacheDir, "cache", ".quarantine", "cache and store directory")
	fs.StringVar(&b.upstream, "upstream", "", "upstream registry URL, or a fixture directory")
}

// session is everything a subcommand needs once the flags are read: resolved
// configuration, an open store and packument cache, a policy engine built from
// that configuration, and a writer that knows whether it can carry colour.
//
// Callers must call close.
type session struct {
	cfg         config.Config
	configPath  string
	configFound bool
	cacheDir    string
	upstream    string

	store  *cas.Store
	cache  *registry.Cache
	engine *policy.Engine
	style  ui.Style
}

func (s *session) close() error { return s.store.Close() }

// source returns the upstream this session was configured with.
func (s *session) source(timeout time.Duration) (registry.Source, error) {
	return registry.NewSource(s.upstream, timeout)
}

// configLabel describes where configuration came from, so the header can say
// "using defaults" rather than naming a file that is not there.
func (s *session) configLabel() string {
	if s.configFound {
		return s.configPath
	}
	return s.configPath + " (not present, using defaults)"
}

// start does everything the five subcommands would otherwise each repeat:
// builds a flag set, lets the caller add its own flags, parses arguments in any
// order, then loads configuration and opens the store.
//
// It returns the session and any positional operands. The caller must call
// session.close.
func start(
	name string,
	args []string,
	out, errOut io.Writer,
	extra func(*flag.FlagSet),
) (*session, []string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(errOut)

	var b baseFlags
	b.bind(fs)
	if extra != nil {
		extra(fs)
	}

	positional, err := parseArgs(fs, args)
	if err != nil {
		return nil, nil, err
	}

	s, err := b.open(out)
	if err != nil {
		return nil, nil, err
	}
	return s, positional, nil
}

// open loads configuration, opens the store and packument cache, and builds a
// policy engine from the result.
func (b *baseFlags) open(out io.Writer) (*session, error) {
	cfg, found, err := config.Load(b.configPath)
	if err != nil {
		return nil, err
	}

	upstream := cfg.Registry
	if b.upstream != "" {
		upstream = b.upstream
	}

	store, err := cas.Open(filepath.Join(b.cacheDir, "store"))
	if err != nil {
		return nil, err
	}
	cache, err := registry.NewCache(filepath.Join(b.cacheDir, "packuments"))
	if err != nil {
		store.Close()
		return nil, err
	}

	return &session{
		cfg:         cfg,
		configPath:  b.configPath,
		configFound: found,
		cacheDir:    b.cacheDir,
		upstream:    upstream,
		store:       store,
		cache:       cache,
		engine:      policy.New(cfg, store, time.Now),
		style:       ui.New(out),
	}, nil
}

// parseArgs parses flags that appear before, between or after positional
// operands, so "audit ./app -upstream dir" behaves the same as
// "audit -upstream dir ./app".
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
	return positional, nil
}
