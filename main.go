// Command quarantine is a local npm registry proxy that blocks a package
// before it reaches node_modules.
//
// Everything it does lives in internal/cli; this file exists only to hand it
// the process arguments and turn its result into an exit code.
package main

import (
	"os"

	"quarantine/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
