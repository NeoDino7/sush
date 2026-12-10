package shell

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// recorder collects the argument lists a Shell dispatches to sush.
type recorder struct {
	calls [][]string
	code  int
}

func (r *recorder) dispatch(args []string) int {
	r.calls = append(r.calls, append([]string(nil), args...))
	return r.code
}

// newTestShell returns a Shell with a recording Dispatch, the firewall
// family, captured output and /bin/sh as the passthrough shell, so tests do
// not depend on the user's $SHELL.
func newTestShell(t *testing.T) (*Shell, *recorder, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	rec := &recorder{}
	var out, errb bytes.Buffer
	s := &Shell{
		Dispatch: rec.dispatch,
		Families: []string{"firewall"},
		In:       strings.NewReader(""),
		Out:      &out,
		Err:      &errb,
		Getenv: func(k string) string {
			if k == "SHELL" {
				return "/bin/sh"
			}
			return os.Getenv(k)
		},
	}
	return s, rec, &out, &errb
}

// keepCwdAndEnv restores the working directory and the variables cd and
// export touch when the test ends.
func keepCwdAndEnv(t *testing.T, vars ...string) {
	t.Helper()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(orig); err != nil {
			t.Errorf("restore cwd: %v", err)
		}
	})
	for _, v := range append([]string{"PWD", "OLDPWD"}, vars...) {
		if old, ok := os.LookupEnv(v); ok {
			t.Setenv(v, old)
		} else {
			t.Setenv(v, "")
			os.Unsetenv(v)
		}
	}
}

func sameDir(t *testing.T, a, b string) bool {
	t.Helper()
	ra, err := filepath.EvalSymlinks(a)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := filepath.EvalSymlinks(b)
	if err != nil {
		t.Fatal(err)
	}
	return ra == rb
}

func TestLineDispatchesFamily(t *testing.T) {
	s, rec, _, _ := newTestShell(t)
	rec.code = 5
	if exit, code := s.Line("firewall allow in port 80"); exit || code != 5 {
		t.Fatalf("Line = (%v, %d), want (false, 5)", exit, code)
	}
	if exit, _ := s.Line("  sush firewall list  "); exit {
		t.Fatal("sush firewall list exited the shell")
	}
	want := [][]string{
		{"firewall", "allow", "in", "port", "80"},
		{"firewall", "list"},
	}
	if !reflect.DeepEqual(rec.calls, want) {
		t.Fatalf("Dispatch calls = %q, want %q", rec.calls, want)
	}
}

func TestLineCdExportPassthrough(t *testing.T) {
	keepCwdAndEnv(t, "FOO")
	s, _, _, errb := newTestShell(t)
	tmp := t.TempDir()

	if exit, code := s.Line("cd " + tmp); exit || code != 0 {
		t.Fatalf("cd: (%v, %d), stderr %q", exit, code, errb)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if !sameDir(t, wd, tmp) {
		t.Fatalf("Getwd = %q, want %q", wd, tmp)
	}

	if exit, code := s.Line("export FOO=bar"); exit || code != 0 {
		t.Fatalf("export: (%v, %d), stderr %q", exit, code, errb)
	}
	if got := os.Getenv("FOO"); got != "bar" {
		t.Fatalf("FOO = %q, want bar", got)
	}

	if exit, code := s.Line("echo $FOO > out.txt"); exit || code != 0 {
		t.Fatalf("passthrough: (%v, %d), stderr %q", exit, code, errb)
	}
	data, err := os.ReadFile(filepath.Join(tmp, "out.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(data)); got != "bar" {
		t.Fatalf("out.txt = %q, want bar", got)
	}
}

func TestLineExit(t *testing.T) {
	s, _, _, _ := newTestShell(t)
	if exit, code := s.Line("exit 3"); !exit || code != 3 {
		t.Fatalf("exit 3 = (%v, %d), want (true, 3)", exit, code)
	}
}

func TestPassthroughShellAvoidsSelf(t *testing.T) {
	tests := []struct{ shell, want string }{
		{"/usr/local/bin/sush", "/bin/sh"},
		{"/bin/zsh", "/bin/zsh"},
		{"", "/bin/sh"},
	}
	for _, tt := range tests {
		getenv := func(k string) string {
			if k == "SHELL" {
				return tt.shell
			}
			return ""
		}
		if got := passthroughShell(getenv); got != tt.want {
			t.Errorf("passthroughShell(SHELL=%q) = %q, want %q", tt.shell, got, tt.want)
		}
	}
}

func TestLineExitDefaultsToLastStatus(t *testing.T) {
	s, _, _, _ := newTestShell(t)
	if _, code := s.Line("false"); code != 1 {
		t.Fatalf("false gave %d, want 1", code)
	}
	if exit, code := s.Line("exit"); !exit || code != 1 {
		t.Fatalf("exit = (%v, %d), want (true, 1)", exit, code)
	}
	if exit, code := s.Line("exit nope"); !exit || code != 2 {
		t.Fatalf("exit nope = (%v, %d), want (true, 2)", exit, code)
	}
	if exit, code := s.Line("exit 1 2"); exit || code != 1 {
		t.Fatalf("exit 1 2 = (%v, %d), want (false, 1)", exit, code)
	}
}

func TestLineIgnoresBlankAndComments(t *testing.T) {
	s, rec, out, errb := newTestShell(t)
	for _, l := range []string{"", "   ", "# firewall allow in port 80", "\t# note"} {
		if exit, code := s.Line(l); exit || code != 0 {
			t.Fatalf("Line(%q) = (%v, %d)", l, exit, code)
		}
	}
	if len(rec.calls) != 0 || out.Len() != 0 || errb.Len() != 0 {
		t.Fatalf("blank lines did something: calls %q out %q err %q", rec.calls, out, errb)
	}
}

func TestLinePassthroughExitCodeAndOutput(t *testing.T) {
	s, rec, out, _ := newTestShell(t)
	if _, code := s.Line("echo hello; exit 7"); code != 7 {
		t.Fatalf("code = %d, want 7", code)
	}
	if out.String() != "hello\n" {
		t.Fatalf("out = %q, want hello", out)
	}
	if len(rec.calls) != 0 {
		t.Fatalf("passthrough dispatched %q", rec.calls)
	}
}

func TestLinePassthroughStdin(t *testing.T) {
	s, _, out, _ := newTestShell(t)
	s.In = strings.NewReader("from stdin\n")
	if _, code := s.Line("cat"); code != 0 {
		t.Fatalf("cat gave %d", code)
	}
	if out.String() != "from stdin\n" {
		t.Fatalf("out = %q", out)
	}
}

func TestLineSushPrefixUnknown(t *testing.T) {
	s, rec, _, errb := newTestShell(t)
	if exit, code := s.Line("sush ls"); exit || code != 2 {
		t.Fatalf("sush ls = (%v, %d), want (false, 2)", exit, code)
	}
	if !strings.Contains(errb.String(), `unknown command "ls"`) {
		t.Fatalf("stderr = %q", errb)
	}
	if len(rec.calls) != 0 {
		t.Fatalf("dispatched %q", rec.calls)
	}
}

func TestLineCdDashHomeAndErrors(t *testing.T) {
	keepCwdAndEnv(t)
	home := t.TempDir()
	other := t.TempDir()
	s, _, out, errb := newTestShell(t)
	s.Getenv = func(k string) string {
		switch k {
		case "HOME":
			return home
		case "SHELL":
			return "/bin/sh"
		}
		return os.Getenv(k)
	}

	if _, code := s.Line("cd -"); code != 1 || !strings.Contains(errb.String(), "OLDPWD not set") {
		t.Fatalf("cd - before any cd: code %d, stderr %q", code, errb)
	}
	if _, code := s.Line("cd " + other); code != 0 {
		t.Fatalf("cd other: %d %q", code, errb)
	}
	if _, code := s.Line("cd"); code != 0 {
		t.Fatalf("cd: %d %q", code, errb)
	}
	wd, _ := os.Getwd()
	if !sameDir(t, wd, home) {
		t.Fatalf("cd without argument: wd %q, want %q", wd, home)
	}
	if !sameDir(t, os.Getenv("PWD"), home) || !sameDir(t, os.Getenv("OLDPWD"), other) {
		t.Fatalf("PWD %q OLDPWD %q", os.Getenv("PWD"), os.Getenv("OLDPWD"))
	}
	out.Reset()
	if _, code := s.Line("cd -"); code != 0 {
		t.Fatalf("cd -: %d %q", code, errb)
	}
	wd, _ = os.Getwd()
	if !sameDir(t, wd, other) {
		t.Fatalf("cd -: wd %q, want %q", wd, other)
	}
	if !sameDir(t, strings.TrimSpace(out.String()), other) {
		t.Fatalf("cd - printed %q, want %q", out, other)
	}
	if err := os.Mkdir(filepath.Join(home, "sub dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, code := s.Line(`cd ~/"sub dir"`); code != 0 {
		t.Fatalf("cd ~/\"sub dir\": %d %q", code, errb)
	}
	wd, _ = os.Getwd()
	if !sameDir(t, wd, filepath.Join(home, "sub dir")) {
		t.Fatalf("wd %q", wd)
	}
	errb.Reset()
	if _, code := s.Line("cd /nonexistent-sush-test"); code != 1 || !strings.Contains(errb.String(), "no such file") {
		t.Fatalf("cd missing: %d %q", code, errb)
	}
	errb.Reset()
	if _, code := s.Line("cd a b"); code != 1 || !strings.Contains(errb.String(), "too many arguments") {
		t.Fatalf("cd a b: %d %q", code, errb)
	}
}

func TestLineExportExpandsAndQuotes(t *testing.T) {
	keepCwdAndEnv(t, "SUSH_A", "SUSH_B", "SUSH_C")
	s, _, _, errb := newTestShell(t)
	os.Setenv("SUSH_A", "one")
	if _, code := s.Line(`export SUSH_B=$SUSH_A:two SUSH_C="three  four"`); code != 0 {
		t.Fatalf("export: %d %q", code, errb)
	}
	if got := os.Getenv("SUSH_B"); got != "one:two" {
		t.Fatalf("SUSH_B = %q", got)
	}
	if got := os.Getenv("SUSH_C"); got != "three  four" {
		t.Fatalf("SUSH_C = %q", got)
	}
	if _, code := s.Line(`export SUSH_B='$SUSH_A'`); code != 0 {
		t.Fatalf("export single quoted: %d %q", code, errb)
	}
	if got := os.Getenv("SUSH_B"); got != "$SUSH_A" {
		t.Fatalf("SUSH_B = %q, want literal $SUSH_A", got)
	}
	if _, code := s.Line("export 1BAD=x"); code != 1 || !strings.Contains(errb.String(), "not a valid identifier") {
		t.Fatalf("export 1BAD: %d %q", code, errb)
	}
}

func TestLineBuiltinRejectsShellOperators(t *testing.T) {
	keepCwdAndEnv(t, "SUSH_A")
	s, _, _, errb := newTestShell(t)
	before, _ := os.Getwd()
	if _, code := s.Line("cd / && ls"); code != 2 || !strings.Contains(errb.String(), "own line") {
		t.Fatalf("cd / && ls: %d %q", code, errb)
	}
	if after, _ := os.Getwd(); after != before {
		t.Fatalf("cwd changed to %q", after)
	}
	errb.Reset()
	if _, code := s.Line("export SUSH_A=$(date)"); code != 2 {
		t.Fatalf("export with $(...): %d %q", code, errb)
	}
	if _, ok := os.LookupEnv("SUSH_A"); ok && os.Getenv("SUSH_A") != "" {
		t.Fatalf("SUSH_A set to %q", os.Getenv("SUSH_A"))
	}
}

func TestLineFamilyWithShellOperatorsRunsSelfThroughShell(t *testing.T) {
	orig := executable
	t.Cleanup(func() { executable = orig })
	executable = func() (string, error) { return "/bin/echo", nil }
	s, rec, out, errb := newTestShell(t)
	if _, code := s.Line("sush firewall list | tr a-z A-Z"); code != 0 {
		t.Fatalf("code %d, stderr %q", code, errb)
	}
	if out.String() != "FIREWALL LIST\n" {
		t.Fatalf("out = %q", out)
	}
	if len(rec.calls) != 0 {
		t.Fatalf("dispatched %q", rec.calls)
	}
}

func TestLineHelp(t *testing.T) {
	s, _, out, _ := newTestShell(t)
	if exit, code := s.Line("help"); exit || code != 0 {
		t.Fatalf("help = (%v, %d)", exit, code)
	}
	for _, want := range []string{"cd", "export", "exit", "help", "firewall", "/bin/sh"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("help output lacks %q:\n%s", want, out)
		}
	}
	first := out.String()
	out.Reset()
	if exit, code := s.Line("sush"); exit || code != 0 || out.String() != first {
		t.Fatalf("bare sush = (%v, %d) %q, want the help text", exit, code, out)
	}
}

func TestRunNonInteractive(t *testing.T) {
	s, rec, _, _ := newTestShell(t)
	s.In = strings.NewReader("firewall --dry-run status\n# comment\nexit 4\nfirewall list\n")
	if code := Run(s, false); code != 4 {
		t.Fatalf("Run = %d, want 4", code)
	}
	want := [][]string{{"firewall", "--dry-run", "status"}}
	if !reflect.DeepEqual(rec.calls, want) {
		t.Fatalf("calls = %q, want %q", rec.calls, want)
	}
}

func TestRunNonInteractiveEOFReturnsLastStatus(t *testing.T) {
	s, rec, _, _ := newTestShell(t)
	rec.code = 3
	s.In = strings.NewReader("true\nfirewall list\n\n")
	if code := Run(s, false); code != 3 {
		t.Fatalf("Run = %d, want 3", code)
	}
}

func TestSplitWords(t *testing.T) {
	env := map[string]string{"HOME": "/home/u", "X": "ex", "EMPTY": ""}
	getenv := func(k string) string { return env[k] }
	tests := []struct {
		line string
		want []string
	}{
		{"cd  /tmp ", []string{"cd", "/tmp"}},
		{`export A="b c" D='$X' E=$X F=${X}y`, []string{"export", "A=b c", "D=$X", "E=ex", "F=exy"}},
		{`cd ~ ~/a ~b a~`, []string{"cd", "/home/u", "/home/u/a", "~b", "a~"}},
		{`export P=~/bin`, []string{"export", "P=/home/u/bin"}},
		{`a\ b "q\"x" $ $1`, []string{"a b", `q"x`, "$", "$1"}},
		{`x "" $EMPTY`, []string{"x", ""}},
		{"cd /tmp # comment", []string{"cd", "/tmp"}},
		{"a#b", []string{"a#b"}},
	}
	for _, tt := range tests {
		got, err := splitWords(tt.line, getenv)
		if err != nil {
			t.Errorf("splitWords(%q) error %v", tt.line, err)
			continue
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("splitWords(%q) = %q, want %q", tt.line, got, tt.want)
		}
	}
	for _, bad := range []string{"cd a; ls", "a | b", "a > f", "a && b", "x $(date)", "x `date`", `x "unterminated`, "x 'unterminated", "x ${A:-b}", `x "$(date)"`} {
		if _, err := splitWords(bad, getenv); err == nil {
			t.Errorf("splitWords(%q) gave no error", bad)
		}
	}
}

func TestHistoryPath(t *testing.T) {
	tests := []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{"XDG_STATE_HOME": "/x/state", "HOME": "/home/u"}, "/x/state/sush/history"},
		{map[string]string{"HOME": "/home/u"}, "/home/u/.local/state/sush/history"},
		{map[string]string{"XDG_STATE_HOME": "relative", "HOME": "/home/u"}, "/home/u/.local/state/sush/history"},
		{map[string]string{}, ""},
	}
	for _, tt := range tests {
		getenv := func(k string) string { return tt.env[k] }
		if got := historyPath(getenv); got != tt.want {
			t.Errorf("historyPath(%v) = %q, want %q", tt.env, got, tt.want)
		}
	}
}

// Flags given to sush itself must reach lines that run through the real
// shell, or `sush --dry-run` would change the firewall for `... | cat`.
func TestLineSelfPassthroughKeepsOuterFlags(t *testing.T) {
	orig := executable
	t.Cleanup(func() { executable = orig })
	executable = func() (string, error) { return "/bin/echo", nil }
	s, _, out, errb := newTestShell(t)
	s.SelfArgs = []string{"--dry-run", "--backend", "nft"}
	if _, code := s.Line("firewall allow in port 80 | cat"); code != 0 {
		t.Fatalf("code %d, stderr %q", code, errb)
	}
	if out.String() != "--dry-run --backend nft firewall allow in port 80\n" {
		t.Fatalf("out = %q", out)
	}
}
