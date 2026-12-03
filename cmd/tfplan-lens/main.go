// Command tfplan-lens turns `terraform show -json` plan output into a
// human-readable, risk-scored summary.
package main

import (
	"os"

	"github.com/GavinDPinto/tfplan-lens/internal/cli"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(cli.Run(os.Args[1:], cli.Env{
		Stdin:   os.Stdin,
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
		Getenv:  os.Getenv,
		IsTTY:   cli.IsTerminal,
		Version: version,
	}))
}
