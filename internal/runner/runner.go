// Package runner turns argv-only commands into printed lines and process
// executions. Nothing in sush builds shell strings: every command is an argv
// slice, and multi-line input travels through Cmd.Stdin.
package runner

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Cmd is one native command.
type Cmd struct {
	Argv  []string
	Stdin string
	// Optional marks a command whose failure is reported as a warning
	// instead of stopping the change (for example `systemctl enable`).
	Optional bool
}

const specialChars = " \t\n'\"$\\`{}()<>|&;*?"

func quote(a string) string {
	if a == "" {
		return "''"
	}
	if !strings.ContainsAny(a, specialChars) {
		return a
	}
	return "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
}

// String renders the command the way a person would type it in a shell.
func (c Cmd) String() string {
	parts := make([]string, len(c.Argv))
	for i, a := range c.Argv {
		parts[i] = quote(a)
	}
	s := strings.Join(parts, " ")
	if c.Stdin != "" {
		in := c.Stdin
		if !strings.HasSuffix(in, "\n") {
			in += "\n"
		}
		s += " <<'EOF'\n" + in + "EOF"
	}
	return s
}

// Runner reads state with Query and changes it with Apply.
type Runner interface {
	// Query runs a read-only command and returns its stdout. It always
	// executes, also in dry-run mode.
	Query(c Cmd) (string, error)
	// Apply prints and runs a command that changes the system.
	Apply(c Cmd) error
}

// Exec runs commands on the local machine.
type Exec struct {
	DryRun bool
	// Sudo prefixes `sudo` (Apply) or `sudo -n` (Query); set when not root.
	Sudo bool
	Out  io.Writer
}

func (e Exec) argv(c Cmd, sudoArgs ...string) []string {
	if e.Sudo {
		return append(append([]string{}, sudoArgs...), c.Argv...)
	}
	argv := append([]string{}, c.Argv...)
	if p, ok := LookBin(argv[0]); ok {
		argv[0] = p
	}
	return argv
}

// Apply prints `> [sudo ]<cmd>` and runs it unless DryRun is set.
func (e Exec) Apply(c Cmd) error {
	prefix := ""
	if e.Sudo {
		prefix = "sudo "
	}
	if e.Out != nil {
		fmt.Fprintf(e.Out, "> %s%s\n", prefix, c.String())
	}
	if e.DryRun {
		return nil
	}
	argv := e.argv(c, "sudo")
	cmd := exec.Command(argv[0], argv[1:]...)
	if c.Stdin != "" {
		cmd.Stdin = strings.NewReader(c.Stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s failed: %v: %s", c.Argv[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Query runs the command and returns stdout; stderr goes into the error.
func (e Exec) Query(c Cmd) (string, error) {
	argv := e.argv(c, "sudo", "-n")
	cmd := exec.Command(argv[0], argv[1:]...)
	if c.Stdin != "" {
		cmd.Stdin = strings.NewReader(c.Stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return stdout.String(), err
		}
		return stdout.String(), fmt.Errorf("%v: %s", err, msg)
	}
	return stdout.String(), nil
}

var sbinDirs = []string{"/usr/sbin", "/sbin"}

// LookBin finds a binary in PATH, then in /usr/sbin and /sbin, which are
// missing from PATH for normal users on Debian.
func LookBin(name string) (string, bool) {
	return lookBin(name, sbinDirs)
}

func lookBin(name string, extra []string) (string, bool) {
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	for _, d := range extra {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
			return p, true
		}
	}
	return "", false
}
