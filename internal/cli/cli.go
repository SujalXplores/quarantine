// Package cli implements the five subcommands and the dispatch between them.
//
// Each subcommand is a func(context.Context, *session, []string, io.Writer)
// error. Flag parsing, configuration loading and store opening are done once,
// in start, so a command body only contains what is particular to it.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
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

// Exit codes. A blocked package is not a failure of the command, so it gets a
// code of its own: CI can tell "a rule fired" from "quarantine broke".
const (
	exitOK      = 0
	exitBlocked = 1
	exitError   = 2
)

// errBlocked reports that a rule fired, not that the command failed.
var errBlocked = errors.New("policy blocked at least one package")

// Run dispatches one invocation and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch name := args[0]; name {
	case "up":
		err = serve(ctx, args[1:], stdout, stderr, false)
	case "offline":
		err = serve(ctx, args[1:], stdout, stderr, true)
	case "audit":
		err = audit(ctx, args[1:], stdout, stderr)
	case "why":
		err = why(ctx, args[1:], stdout, stderr)
	case "verify":
		err = verify(ctx, args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "quarantine: unknown command %q\n\n", name)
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
