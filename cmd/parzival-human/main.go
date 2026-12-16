//go:build darwin

// Command parzival-human releases a human-only credential to one trusted
// command, after a fresh interactive 1Password sign-in. See MANUAL.md, "Use a
// Human-Only Credential on a Mac", and THREAT-MODEL.md, "parzival-human".
package main

import (
	"os"

	"github.com/kevinpinscoe/parzival/internal/human"
)

// Set at build time with -ldflags, as in cmd/parzival.
var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	os.Exit(human.Main(os.Args[1:], version+" ("+commit+")"))
}
