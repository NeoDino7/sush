// Package shell implements the interactive sush prompt: lines that start
// with a sush command family run in sush, a few built-ins (cd, export, exit,
// help) change sush's own state, and every other line runs in the user's
// real shell with the terminal attached.
package shell

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/ergochat/readline"
)

// Shell holds the state of one sush prompt session.
type Shell struct {
	// Dispatch runs a sush command; args[0] is the family name.
	Dispatch func(args []string) int
	// Families are the first words that go to Dispatch.
	Families []string
	In       io.Reader
	Out, Err io.Writer
	// Getenv reads the environment; nil means os.Getenv.
	Getenv func(string) string
	// SelfArgs are flags put before the line when a family line needs the
	// real shell and runs this binary from there (the flags sush got).
	SelfArgs []string

	prevDir string // directory before the last successful cd, for cd -
	last    int    // status of the last executed line, for a bare exit
}

// executable locates the running sush binary; tests replace it.
var executable = os.Executable

var errOperator = errors.New("shell operator")

// Line runs one input line. exit reports that the user asked to leave sush,
// with code as the exit status.
func (s *Shell) Line(line string) (exit bool, code int) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return false, 0
	}
	explicit := false
	if firstWord(line) == "sush" {
		explicit = true
		line = strings.TrimSpace(line[len("sush"):])
		if line == "" || strings.HasPrefix(line, "#") {
			s.help()
			return s.done(0)
		}
	}
	name := firstWord(line)
	builtin := slices.Contains(builtinNames, name)
	family := slices.Contains(s.Families, name)
	if !builtin && !family {
		if explicit {
			s.errorf("unknown command %q; sush knows: %s", name, strings.Join(s.Families, ", "))
			return s.done(2)
		}
		return s.done(s.passthrough(line))
	}

	words, err := splitWords(line, s.getenv)
	if err != nil {
		switch {
		case errors.Is(err, errOperator) && family:
			// Pipes, redirects and the like need a real shell: run this
			// binary from there so `firewall list | less` still works.
			return s.done(s.passthroughSelf(line))
		case errors.Is(err, errOperator):
			s.errorf("%s is a sush built-in and takes plain words only (no ; & | < > ( ) $( or backticks); put it on its own line", name)
		default:
			s.errorf("%s: %v", name, err)
		}
		return s.done(2)
	}

	switch name {
	case "cd":
		return s.done(s.cd(words[1:]))
	case "export":
		return s.done(s.export(words[1:]))
	case "help":
		s.help()
		return s.done(0)
	case "exit":
		return s.exit(words[1:])
	}
	if s.Dispatch == nil {
		s.errorf("no handler for %q", name)
		return s.done(1)
	}
	return s.done(s.Dispatch(words))
}

func (s *Shell) done(code int) (bool, int) {
	s.last = code
	return false, code
}

func (s *Shell) getenv(k string) string {
	if s.Getenv != nil {
		return s.Getenv(k)
	}
	return os.Getenv(k)
}

func (s *Shell) stdout() io.Writer {
	if s.Out == nil {
		return io.Discard
	}
	return s.Out
}

func (s *Shell) stderr() io.Writer {
	if s.Err == nil {
		return io.Discard
	}
	return s.Err
}

func (s *Shell) errorf(format string, a ...any) {
	fmt.Fprintf(s.stderr(), "sush: "+format+"\n", a...)
}

func firstWord(line string) string {
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		return line[:i]
	}
	return line
}

// cd changes sush's working directory: no argument means $HOME, "-" the
// previous directory. PWD and OLDPWD follow so child shells agree.
func (s *Shell) cd(args []string) int {
	var dir string
	announce := false
	switch {
	case len(args) > 1:
		s.errorf("cd: too many arguments")
		return 1
	case len(args) == 0:
		if dir = s.getenv("HOME"); dir == "" {
			s.errorf("cd: HOME not set")
			return 1
		}
	case args[0] == "-":
		if dir = s.prevDir; dir == "" {
			s.errorf("cd: OLDPWD not set")
			return 1
		}
		announce = true
	default:
		dir = args[0]
	}
	old, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		s.errorf("cd: %s: %v", dir, err)
		return 1
	}
	now, err := os.Getwd()
	if err != nil {
		now = dir
	}
	s.prevDir = old
	os.Setenv("OLDPWD", old)
	os.Setenv("PWD", now)
	if announce {
		fmt.Fprintln(s.stdout(), now)
	}
	return 0
}

// export sets environment variables in sush itself, so every later
// passthrough command inherits them. Without arguments it lists them.
func (s *Shell) export(args []string) int {
	if len(args) == 0 {
		env := os.Environ()
		sort.Strings(env)
		for _, kv := range env {
			fmt.Fprintf(s.stdout(), "export %s\n", kv)
		}
		return 0
	}
	code := 0
	for _, a := range args {
		k, v, hasValue := strings.Cut(a, "=")
		if !validName(k) {
			s.errorf("export: %q: not a valid identifier", a)
			code = 1
			continue
		}
		if !hasValue {
			continue // every sush variable is already exported
		}
		if err := os.Setenv(k, v); err != nil {
			s.errorf("export: %v", err)
			code = 1
		}
	}
	return code
}

func validName(k string) bool {
	if k == "" {
		return false
	}
	for i, c := range k {
		if c != '_' && !('a' <= c && c <= 'z') && !('A' <= c && c <= 'Z') && (i == 0 || !('0' <= c && c <= '9')) {
			return false
		}
	}
	return true
}

// exit leaves sush with status n, or with the last status when n is
// missing. Like sh, a non-numeric n exits 2 and extra arguments refuse.
func (s *Shell) exit(args []string) (bool, int) {
	switch len(args) {
	case 0:
		return true, s.last
	case 1:
		n, err := strconv.Atoi(args[0])
		if err != nil {
			s.errorf("exit: %s: numeric argument required", args[0])
			return true, 2
		}
		return true, n & 0xff
	}
	s.errorf("exit: too many arguments")
	return s.done(1)
}

func (s *Shell) help() {
	w := s.stdout()
	fmt.Fprintf(w, "sush shell: sush commands run in sush, every other line runs in %s.\n", passthroughShell(s.getenv))
	fmt.Fprintln(w, "built-ins:")
	fmt.Fprintln(w, "  cd [dir|-|~]     change directory (no dir: $HOME, -: previous directory)")
	fmt.Fprintln(w, "  export K=V ...   set environment variables for later commands")
	fmt.Fprintln(w, "  exit [n]         leave sush (Ctrl-D works too)")
	fmt.Fprintln(w, "  help             show this help")
	if len(s.Families) > 0 {
		fmt.Fprintln(w, "sush commands:")
		for _, f := range s.Families {
			fmt.Fprintf(w, "  %-16s see: %s help\n", f+" ...", f)
		}
	}
	fmt.Fprintln(w, "Tab completes sush commands.")
}

// passthroughShell is the shell that runs non-sush lines: $SHELL, or
// /bin/sh when $SHELL is empty or is sush itself (sush as a login shell
// would otherwise recurse forever).
func passthroughShell(getenv func(string) string) string {
	sh := getenv("SHELL")
	if sh == "" || filepath.Base(sh) == "sush" || isSelf(sh) {
		return "/bin/sh"
	}
	return sh
}

// isSelf reports whether path is the running binary under another name.
func isSelf(path string) bool {
	exe, err := executable()
	if err != nil {
		return false
	}
	a, err := os.Stat(path)
	if err != nil {
		return false
	}
	b, err := os.Stat(exe)
	if err != nil {
		return false
	}
	return os.SameFile(a, b)
}

// passthrough runs line with `<shell> -c line` in sush's cwd and
// environment, wired to the shell's stdio, and returns its exit status.
func (s *Shell) passthrough(line string) int {
	sh := passthroughShell(s.getenv)
	cmd := exec.Command(sh, "-c", line)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s.In, s.Out, s.Err

	// The terminal sends Ctrl-C and Ctrl-\ to sush as well as to the child;
	// catch them while the child runs so only the child stops. Catching
	// (not ignoring) matters: ignored signals stay ignored across exec.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGQUIT)
	defer signal.Stop(sigs)

	err := cmd.Run()
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			if ws.Signal() == syscall.SIGINT {
				fmt.Fprintln(s.stderr()) // the terminal echoed ^C without a newline
			}
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	s.errorf("%s: %v", sh, err)
	return 127
}

// passthroughSelf runs a sush command line that needs shell syntax by
// handing `<this binary> <line>` to the real shell.
func (s *Shell) passthroughSelf(line string) int {
	exe, err := executable()
	if err != nil {
		s.errorf("cannot find the sush binary: %v", err)
		return 1
	}
	cmd := shellQuote(exe)
	for _, a := range s.SelfArgs {
		cmd += " " + shellQuote(a)
	}
	return s.passthrough(cmd + " " + line)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// splitWords splits a line for sush's own commands with the common subset
// of shell word rules: blanks separate words, '...' is literal, "..."
// expands variables, a backslash escapes one character, $NAME and ${NAME}
// expand through getenv, ~ at the start of a word (or of an assignment
// value) is $HOME and an unquoted # starts a comment. Anything that needs a
// real shell (; & | < > ( ) $( and backticks) returns errOperator.
func splitWords(line string, getenv func(string) string) ([]string, error) {
	var words []string
	var cur strings.Builder
	inWord := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == ' ' || c == '\t':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		case c == '#' && !inWord:
			return words, nil
		case c == '\'':
			end := strings.IndexByte(line[i+1:], '\'')
			if end < 0 {
				return nil, errors.New("unterminated ' quote")
			}
			cur.WriteString(line[i+1 : i+1+end])
			i += end + 1
			inWord = true
		case c == '"':
			inWord = true
			closed := false
			for i++; i < len(line); i++ {
				d := line[i]
				if d == '"' {
					closed = true
					break
				}
				switch {
				case d == '\\' && i+1 < len(line) && strings.IndexByte("$`\"\\", line[i+1]) >= 0:
					i++
					cur.WriteByte(line[i])
				case d == '`':
					return nil, errOperator
				case d == '$':
					n, err := expandVar(line[i:], getenv, &cur)
					if err != nil {
						return nil, err
					}
					i += n - 1
				default:
					cur.WriteByte(d)
				}
			}
			if !closed {
				return nil, errors.New(`unterminated " quote`)
			}
		case c == '\\':
			if i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
			}
			inWord = true
		case c == '$':
			before := cur.Len()
			n, err := expandVar(line[i:], getenv, &cur)
			if err != nil {
				return nil, err
			}
			i += n - 1
			// Like sh, an unquoted expansion to nothing makes no word.
			inWord = inWord || cur.Len() > before
		case c == '~' && tildeAllowed(inWord, cur.String()) &&
			(i+1 == len(line) || strings.IndexByte("/ \t", line[i+1]) >= 0) && getenv("HOME") != "":
			cur.WriteString(getenv("HOME"))
			inWord = true
		case strings.IndexByte(";&|<>()`", c) >= 0:
			return nil, errOperator
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words, nil
}

// tildeAllowed reports whether a ~ here starts a word or an assignment value.
func tildeAllowed(inWord bool, cur string) bool {
	if !inWord {
		return true
	}
	k, v, ok := strings.Cut(cur, "=")
	return ok && v == "" && validName(k)
}

// expandVar expands the $NAME or ${NAME} at the start of s into cur and
// returns how many bytes it consumed. A $ not followed by a name is literal.
func expandVar(s string, getenv func(string) string, cur *strings.Builder) (int, error) {
	if len(s) > 1 && s[1] == '(' {
		return 0, errOperator
	}
	if len(s) > 1 && s[1] == '{' {
		end := strings.IndexByte(s, '}')
		if end < 0 || !validName(s[2:end]) {
			return 0, errors.New("only plain ${NAME} is supported")
		}
		cur.WriteString(getenv(s[2:end]))
		return end + 1, nil
	}
	n := 1
	for n < len(s) && (s[n] == '_' || ('a' <= s[n] && s[n] <= 'z') || ('A' <= s[n] && s[n] <= 'Z') || (n > 1 && '0' <= s[n] && s[n] <= '9')) {
		n++
	}
	if n == 1 {
		cur.WriteByte('$')
		return 1, nil
	}
	cur.WriteString(getenv(s[1:n]))
	return n, nil
}

// Run runs a sush session until exit or end of input and returns the exit
// status. interactive uses readline (prompt, history, completion); otherwise
// lines are read from s.In.
func Run(s *Shell, interactive bool) int {
	if interactive {
		return runInteractive(s)
	}
	sc := bufio.NewScanner(s.In)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		if exit, code := s.Line(sc.Text()); exit {
			return code
		}
	}
	if err := sc.Err(); err != nil {
		s.errorf("reading input: %v", err)
		return 1
	}
	return s.last
}

func runInteractive(s *Shell) int {
	hist := historyPath(s.getenv)
	if hist != "" {
		if err := os.MkdirAll(filepath.Dir(hist), 0o700); err != nil {
			s.errorf("history disabled: %v", err)
			hist = ""
		}
	}
	rl, err := readline.NewFromConfig(&readline.Config{
		Prompt:       "sush> ",
		HistoryFile:  hist,
		AutoComplete: completer{},
	})
	if err != nil {
		s.errorf("%v", err)
		return 1
	}
	defer rl.Close()
	for {
		line, err := rl.ReadLine()
		switch {
		case errors.Is(err, readline.ErrInterrupt):
			continue // Ctrl-C at the prompt drops the line
		case errors.Is(err, io.EOF):
			return 0
		case err != nil:
			s.errorf("%v", err)
			return 1
		}
		if exit, code := s.Line(line); exit {
			return code
		}
	}
}

// historyPath is $XDG_STATE_HOME/sush/history, else
// ~/.local/state/sush/history, or "" when neither is known.
func historyPath(getenv func(string) string) string {
	if d := getenv("XDG_STATE_HOME"); filepath.IsAbs(d) {
		return filepath.Join(d, "sush", "history")
	}
	if h := getenv("HOME"); h != "" {
		return filepath.Join(h, ".local", "state", "sush", "history")
	}
	return ""
}
