// Command sush: one command language for the firewall tools on Arch,
// Debian and RHEL. Run as "firewall" (a symlink) it is "sush firewall".
package main

import (
	"os"

	"github.com/NeoDino7/sush/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args, os.Stdin, os.Stdout, os.Stderr))
}
