// Command quarantine is a local npm registry proxy that blocks a package
// before it reaches node_modules.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"quarantine/internal/cas"
	"quarantine/internal/config"
	"quarantine/internal/policy"
	"quarantine/internal/registry"
)

const usage = `quarantine blocks a malicious or untrustworthy npm package before it reaches node_modules.

usage: quarantine <command> [flags]

commands:
  up                     start the proxy on :4873
  offline                start the proxy in replay only mode, no upstream fetches
  audit [dir]            resolve the dependency tree offline and print a risk report
  why <pkg>@<version>    explain every policy decision for one package
  verify                 recheck every cached tarball against its recorded digest

common flags:
  -config path   configuration file (default quarantine.conf)
  -cache dir     cache and store directory (default .quarantine)
  -upstream url  upstream registry, or a fixture directory for offline use

point npm at it with:
  npm config set registry http://localhost:4873
`

// exit codes: 0 clean, 1 a rule blocked something, 2 the command itself failed.
const (
	exitOK      = 0
	exitBlocked = 1
	exitError   = 2
)

// errBlocked reports that a rule fired, not that the command failed.
var errBlocked = errors.New("policy blocked at least one package")

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch args[0] {
	case "up":
		err = cmdServe(ctx, args[1:], stdout, stderr, false)
	case "offline":
		err = cmdServe(ctx, args[1:], stdout, stderr, true)
	case "audit":
		err = cmdAudit(ctx, args[1:], stdout)
	case "why":
		err = cmdWhy(ctx, args[1:], stdout)
	case "verify":
		err = cmdVerify(ctx, args[1:], stdout)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "quarantine: unknown command %q\n\n", args[0])
		fmt.Fprint(stderr, usage)
		return exitError
	}

	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, errBlocked):
		return exitBlocked
	case errors.Is(err, context.Canceled):
		return exitOK
	case errors.Is(err, flag.ErrHelp):
		return exitError
	default:
		fmt.Fprintln(stderr, "quarantine:", err)
		return exitError
	}
}

// common holds the flags every subcommand accepts.
type common struct {
	configPath string
	cacheDir   string
	upstream   string
}

func (c *common) bind(fs *flag.FlagSet) {
	fs.StringVar(&c.configPath, "config", "quarantine.conf", "configuration file")
	fs.StringVar(&c.cacheDir, "cache", ".quarantine", "cache and store directory")
	fs.StringVar(&c.upstream, "upstream", "", "upstream registry URL, or a fixture directory")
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

// session is everything a subcommand needs after the flags are read.
type session struct {
	cfg         config.Config
	configFound bool
	store       *cas.Store
	cache       *registry.Cache
	engine      *policy.Engine
	upstream    string
}

func (s *session) close() error { return s.store.Close() }

// open loads configuration, opens the store and builds a policy engine.
func (c *common) open() (*session, error) {
	cfg, found, err := config.Load(c.configPath)
	if err != nil {
		return nil, err
	}
	upstream := cfg.Registry
	if c.upstream != "" {
		upstream = c.upstream
	}
	store, err := cas.Open(filepath.Join(c.cacheDir, "store"))
	if err != nil {
		return nil, err
	}
	cache, err := registry.NewCache(filepath.Join(c.cacheDir, "packuments"))
	if err != nil {
		store.Close()
		return nil, err
	}
	return &session{
		cfg:         cfg,
		configFound: found,
		store:       store,
		cache:       cache,
		engine:      policy.New(cfg, store, time.Now),
		upstream:    upstream,
	}, nil
}

// source returns the upstream the session was configured with.
func (s *session) source(timeout time.Duration) (registry.Source, error) {
	return registry.NewSource(s.upstream, timeout)
}
