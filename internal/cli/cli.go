// Package cli is sush's entry point: argv[0] dispatch, global flags and
// the wiring of the real runner, config and host facts.
package cli

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/NeoDino7/sush/internal/config"
	"github.com/NeoDino7/sush/internal/detect"
	"github.com/NeoDino7/sush/internal/firewall"
	"github.com/NeoDino7/sush/internal/runner"
	"github.com/NeoDino7/sush/internal/shell"
)

// Version is set at build time with -ldflags "-X .../cli.Version=...".
var Version = "dev"

const usage = `sush: one command language for the firewall tools on Arch, Debian and RHEL.

usage:
  sush [flags]          open the sush> prompt (flags apply to every line)
  sush firewall ...     run a firewall command (sush firewall help)
  sush --version

A symlink named firewall runs "sush firewall".
`

// SplitGlobalFlags pulls --dry-run, --temp, --yes and --backend X (or
// --backend=X) out of args, wherever they are. Any other --flag is an
// error, except --help and --version, which stay in the rest.
func SplitGlobalFlags(args []string) (firewall.Options, []string, error) {
	var o firewall.Options
	rest := []string{}
	setBackend := func(v string) error {
		for _, b := range config.BackendValues {
			if v == b {
				o.Backend = v
				return nil
			}
		}
		return fmt.Errorf("--backend %q is not one of %s", v, strings.Join(config.BackendValues, ", "))
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--dry-run":
			o.DryRun = true
		case a == "--temp":
			o.Temp = true
		case a == "--yes":
			o.Yes = true
		case a == "--backend":
			if i+1 >= len(args) {
				return o, nil, fmt.Errorf("--backend needs a value: %s", strings.Join(config.BackendValues, ", "))
			}
			i++
			if err := setBackend(args[i]); err != nil {
				return o, nil, err
			}
		case strings.HasPrefix(a, "--backend="):
			if err := setBackend(strings.TrimPrefix(a, "--backend=")); err != nil {
				return o, nil, err
			}
		case a == "--help" || a == "--version":
			rest = append(rest, a)
		case strings.HasPrefix(a, "--"):
			return o, nil, fmt.Errorf("unknown flag %q (known: --dry-run, --temp, --yes, --backend)", a)
		default:
			rest = append(rest, a)
		}
	}
	return o, rest, nil
}

// Main runs sush and returns the exit code.
func Main(argv []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var args []string
	if len(argv) > 1 {
		args = argv[1:]
	}
	if len(argv) > 0 && filepath.Base(argv[0]) == "firewall" {
		args = append([]string{"firewall"}, args...)
	}
	o, rest, err := SplitGlobalFlags(args)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if len(rest) == 0 {
		return runShell(o, stdin, stdout, stderr)
	}
	switch rest[0] {
	case "firewall":
		return runFirewall(rest[1:], o, stdin, stdout, stderr)
	case "--version", "version":
		fmt.Fprintf(stdout, "sush %s\n", Version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "unknown command %q; sush knows: firewall\n", rest[0])
	return 2
}

func configPath() string {
	if p := os.Getenv("SUSH_CONFIG"); p != "" {
		return p
	}
	return config.DefaultPath
}

func osRelease() string {
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if b, err := os.ReadFile(p); err == nil {
			return string(b)
		}
	}
	return ""
}

func runFirewall(args []string, o firewall.Options, stdin io.Reader, stdout, stderr io.Writer) int {
	cfg, warns, err := config.Load(configPath())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	for _, w := range warns {
		fmt.Fprintln(stderr, "warning: "+w)
	}
	interactive := isTerminal(stdin)
	ex := runner.Exec{DryRun: o.DryRun, Sudo: os.Geteuid() != 0, Out: stdout}
	env := firewall.Env{
		Runner: ex,
		Config: cfg,
		Getenv: sessionGetenv(os.Getenv, func(k string) string {
			return detect.ParentEnv("/proc", os.Getpid(), k)
		}),
		UnderSSH:    func() bool { return detect.SSHAncestor("/proc", os.Getpid()) },
		In:          stdin,
		Out:         stdout,
		Err:         stderr,
		Interactive: interactive,
		Gather: func() detect.Facts {
			if ex.Sudo && interactive {
				primeSudo(func(attached bool, argv ...string) error {
					c := exec.Command(argv[0], argv[1:]...)
					if attached {
						c.Stdin, c.Stdout, c.Stderr = stdin, stdout, stderr
					}
					return c.Run()
				})
			}
			look := func(n string) bool { _, ok := runner.LookBin(n); return ok }
			return detect.Gather(ex, look, osRelease())
		},
	}
	return firewall.Run(args, o, env)
}

// mergeOptions combines the flags given to sush itself with those on one
// shell line: switches add up, a line's --backend wins.
func mergeOptions(outer, line firewall.Options) firewall.Options {
	m := firewall.Options{
		DryRun:  outer.DryRun || line.DryRun,
		Temp:    outer.Temp || line.Temp,
		Yes:     outer.Yes || line.Yes,
		Backend: outer.Backend,
	}
	if line.Backend != "" {
		m.Backend = line.Backend
	}
	return m
}

// runShell opens the sush> prompt. Flags given to sush itself apply to
// every firewall line.
func runShell(o firewall.Options, stdin io.Reader, stdout, stderr io.Writer) int {
	s := &shell.Shell{
		Families: []string{"firewall"},
		In:       stdin,
		Out:      stdout,
		Err:      stderr,
		Getenv:   os.Getenv,
		SelfArgs: optionFlags(o),
		Dispatch: func(words []string) int {
			lo, rest, err := SplitGlobalFlags(words)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 2
			}
			return runFirewall(rest[1:], mergeOptions(o, lo), stdin, stdout, stderr)
		},
	}
	return shell.Run(s, isTerminal(stdin))
}

// primeSudo makes the probes' `sudo -n` work: when sudo already runs
// without a password nothing is asked, otherwise `sudo -v` asks once with
// the terminal attached. On failure the probes fail and Problems says why.
func primeSudo(run func(attached bool, argv ...string) error) {
	if run(false, "sudo", "-n", "true") == nil {
		return
	}
	_ = run(true, "sudo", "-v")
}

// optionFlags renders options back into the flags SplitGlobalFlags reads.
func optionFlags(o firewall.Options) []string {
	var f []string
	if o.DryRun {
		f = append(f, "--dry-run")
	}
	if o.Temp {
		f = append(f, "--temp")
	}
	if o.Yes {
		f = append(f, "--yes")
	}
	if o.Backend != "" {
		f = append(f, "--backend", o.Backend)
	}
	return f
}

// sessionGetenv reads the environment, and for SSH_CONNECTION falls back to
// the ancestors' environments: sudo and su drop it, which would switch the
// SSH lockout guard off exactly when an admin runs `sudo firewall ...`.
func sessionGetenv(getenv, parents func(string) string) func(string) string {
	return func(k string) string {
		v := getenv(k)
		if v == "" && k == "SSH_CONNECTION" {
			v = parents(k)
		}
		return v
	}
}
