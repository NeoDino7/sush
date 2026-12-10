package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/NeoDino7/sush/internal/firewall"
)

func TestSplitGlobalFlags(t *testing.T) {
	o, rest, err := SplitGlobalFlags(strings.Fields("firewall allow --dry-run port 80 --backend nft"))
	if err != nil {
		t.Fatal(err)
	}
	if want := (firewall.Options{DryRun: true, Backend: "nft"}); o != want {
		t.Fatalf("options %+v", o)
	}
	if !reflect.DeepEqual(rest, strings.Fields("firewall allow port 80")) {
		t.Fatalf("rest %q", rest)
	}
	o, _, err = SplitGlobalFlags(strings.Fields("--temp --yes --backend=ufw firewall list"))
	if err != nil || o != (firewall.Options{Temp: true, Yes: true, Backend: "ufw"}) {
		t.Fatalf("got %+v %v", o, err)
	}
	for _, bad := range []string{"firewall list --backend", "firewall --bogus list", "--backend= firewall"} {
		if _, _, err := SplitGlobalFlags(strings.Fields(bad)); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
	_, rest, err = SplitGlobalFlags([]string{"--version"})
	if err != nil || !reflect.DeepEqual(rest, []string{"--version"}) {
		t.Fatalf("--version passes through: %q %v", rest, err)
	}
}

func run(argv ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Main(argv, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

func TestMainArgv0(t *testing.T) {
	t.Setenv("SUSH_CONFIG", filepath.Join(t.TempDir(), "none"))
	code, out, _ := run("/usr/local/bin/firewall", "help")
	if code != 0 || !strings.Contains(out, "firewall allow|deny|reject") {
		t.Fatalf("exit %d out %q", code, out)
	}
	if code, _, errs := run("sush", "nope"); code != 2 || !strings.Contains(errs, `unknown command "nope"; sush knows: firewall`) {
		t.Fatalf("exit %d err %q", code, errs)
	}
	if code, out, _ := run("sush", "--version"); code != 0 || out != "sush dev\n" {
		t.Fatalf("exit %d out %q", code, out)
	}
	if code, _, errs := run("sush", "firewall", "--bogus"); code != 2 || !strings.Contains(errs, "--bogus") {
		t.Fatalf("exit %d err %q", code, errs)
	}
}

func TestMainSyntaxErrorBeforeProbing(t *testing.T) {
	t.Setenv("SUSH_CONFIG", filepath.Join(t.TempDir(), "none"))
	// A bad rule is reported before any sudo prompt or probe runs.
	code, _, errs := run("firewall", "allow", "port", "ssh")
	if code != 2 || !strings.Contains(errs, "not a number") {
		t.Fatalf("exit %d err %q", code, errs)
	}
}

func TestInteractiveNeedsATerminal(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if isTerminal(f) {
		t.Fatal("/dev/null is a char device, not a terminal")
	}
	if isTerminal(strings.NewReader("")) {
		t.Fatal("a plain reader is not a terminal")
	}
}

func TestMainNoArgsOpensShell(t *testing.T) {
	t.Setenv("SUSH_CONFIG", filepath.Join(t.TempDir(), "none"))
	var out, errb bytes.Buffer
	in := strings.NewReader("firewall help\nfirewall --bogus\nsush --version\nexit 4\n")
	code := Main([]string{"sush"}, in, &out, &errb)
	if code != 4 {
		t.Fatalf("exit %d err %q", code, errb.String())
	}
	if !strings.Contains(out.String(), "firewall allow|deny|reject") {
		t.Errorf("out %q", out.String())
	}
	if !strings.Contains(errb.String(), "--bogus") {
		t.Errorf("per-line flags are parsed: err %q", errb.String())
	}
}

func TestMergeOptions(t *testing.T) {
	outer := firewall.Options{DryRun: true, Backend: "nft"}
	got := mergeOptions(outer, firewall.Options{Yes: true, Backend: "ufw"})
	if got != (firewall.Options{DryRun: true, Yes: true, Backend: "ufw"}) {
		t.Fatalf("got %+v", got)
	}
	if got := mergeOptions(outer, firewall.Options{}); got != outer {
		t.Fatalf("got %+v", got)
	}
}

func TestPrimeSudoSkipsPromptWhenNotNeeded(t *testing.T) {
	var calls []string
	ok := func(interactive bool, argv ...string) error {
		calls = append(calls, strings.Join(argv, " "))
		return nil
	}
	primeSudo(ok)
	if !reflect.DeepEqual(calls, []string{"sudo -n true"}) {
		t.Fatalf("calls %q", calls)
	}
	calls = nil
	needsPassword := func(interactive bool, argv ...string) error {
		calls = append(calls, strings.Join(argv, " "))
		if !interactive {
			return os.ErrPermission
		}
		return nil
	}
	primeSudo(needsPassword)
	if !reflect.DeepEqual(calls, []string{"sudo -n true", "sudo -v"}) {
		t.Fatalf("calls %q", calls)
	}
}

func TestOptionFlagsRoundTrip(t *testing.T) {
	for _, o := range []firewall.Options{{}, {DryRun: true}, {Temp: true, Yes: true, Backend: "nft"}} {
		got, rest, err := SplitGlobalFlags(append(optionFlags(o), "firewall"))
		if err != nil || got != o || !reflect.DeepEqual(rest, []string{"firewall"}) {
			t.Errorf("%+v: got %+v %q %v", o, got, rest, err)
		}
	}
}

func TestSessionGetenvFallsBackToParents(t *testing.T) {
	own := map[string]string{"HOME": "/root"}
	parents := 0
	g := sessionGetenv(func(k string) string { return own[k] }, func(k string) string {
		parents++
		return "203.0.113.7 5 192.0.2.10 22"
	})
	if got := g("SSH_CONNECTION"); got != "203.0.113.7 5 192.0.2.10 22" {
		t.Fatalf("got %q", got)
	}
	if g("HOME") != "/root" || g("OTHER") != "" || parents != 1 {
		t.Fatalf("only SSH_CONNECTION looks at parents (%d lookups)", parents)
	}
	own["SSH_CONNECTION"] = "198.51.100.1 5 192.0.2.10 2222"
	if got := g("SSH_CONNECTION"); got != own["SSH_CONNECTION"] || parents != 1 {
		t.Fatalf("own value wins: %q", got)
	}
}
