package firewall

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/NeoDino7/sush/internal/config"
	"github.com/NeoDino7/sush/internal/detect"
	"github.com/NeoDino7/sush/internal/runner"
)

type fakeBackend struct {
	sush, foreign []Rule
	def           map[Direction]Policy
	addPlan       Plan
	calls         []string
}

func (f *fakeBackend) Name() string { return "fake" }
func (f *fakeBackend) Rules() ([]Rule, []Rule, error) {
	return f.sush, f.foreign, nil
}
func (f *fakeBackend) Default(d Direction) (Policy, error) { return f.def[d], nil }
func (f *fakeBackend) Add(r Rule, temp bool) (Plan, error) {
	f.calls = append(f.calls, "add "+r.String())
	return f.addPlan, nil
}
func (f *fakeBackend) Delete(r Rule, temp bool) (Plan, error) {
	f.calls = append(f.calls, "delete "+r.String())
	return Plan{Cmds: []runner.Cmd{{Argv: []string{"echo", "delete"}}}}, nil
}
func (f *fakeBackend) SetDefault(p Policy, d Direction, temp bool) (Plan, error) {
	f.calls = append(f.calls, "default "+p.String()+" "+d.String())
	return Plan{Cmds: []runner.Cmd{{Argv: []string{"echo", "default"}}}}, nil
}
func (f *fakeBackend) Persist() (Plan, error) {
	f.calls = append(f.calls, "persist")
	return Plan{}, nil
}
func (f *fakeBackend) List() (string, error) { return "native listing\n", nil }

type harness struct {
	fb       *fakeBackend
	run      *runner.Fake
	out, err bytes.Buffer
	env      Env
}

func newHarness(t *testing.T, fb *fakeBackend, vars map[string]string) *harness {
	t.Helper()
	if fb.def == nil {
		fb.def = map[Direction]Policy{In: PolicyDeny, Out: PolicyAllow}
	}
	h := &harness{fb: fb, run: &runner.Fake{}}
	h.env = Env{
		Runner: h.run,
		Facts:  detect.Facts{Distro: detect.Distro{Family: detect.Debian, Name: "Debian"}, Bins: map[string]bool{"nft": true}},
		Config: config.Config{Backend: "nft"},
		Getenv: envOf(vars),
		In:     strings.NewReader(""),
		Out:    &h.out,
		Err:    &h.err,
		NewBackend: func(string) (Backend, error) {
			return fb, nil
		},
	}
	return h
}

func (h *harness) do(o Options, line string) int {
	return Run(strings.Fields(line), o, h.env)
}

func echoPlan(word string) Plan {
	return Plan{Cmds: []runner.Cmd{{Argv: []string{"echo", word}}}}
}

func TestRunAddApplies(t *testing.T) {
	h := newHarness(t, &fakeBackend{addPlan: echoPlan("x")}, nil)
	if code := h.do(Options{}, "allow in port 80"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if len(h.run.Applied) != 1 || h.run.Applied[0].Argv[1] != "x" {
		t.Fatalf("applied %v", h.run.Applied)
	}
	if !strings.Contains(h.out.String(), "backend: fake") || !strings.HasSuffix(h.out.String(), "ok\n") {
		t.Fatalf("out %q", h.out.String())
	}
	if !reflect.DeepEqual(h.fb.calls, []string{"add allow in port 80", "persist"}) {
		t.Fatalf("calls %q", h.fb.calls)
	}
}

func TestRunDryRunSaysSo(t *testing.T) {
	h := newHarness(t, &fakeBackend{addPlan: echoPlan("x")}, nil)
	h.do(Options{DryRun: true}, "allow in port 80")
	if !strings.Contains(h.out.String(), "dry run: nothing changed") {
		t.Fatalf("out %q", h.out.String())
	}
}

func TestRunTempSkipsPersist(t *testing.T) {
	h := newHarness(t, &fakeBackend{addPlan: echoPlan("x")}, nil)
	h.do(Options{Temp: true}, "allow in port 80")
	if !reflect.DeepEqual(h.fb.calls, []string{"add allow in port 80"}) {
		t.Fatalf("calls %q", h.fb.calls)
	}
}

func TestRunDuplicateAddsNothing(t *testing.T) {
	h := newHarness(t, &fakeBackend{sush: rules(t, "allow in port 80")}, nil)
	if code := h.do(Options{}, "allow in port 80"); code != 0 || strings.Contains(strings.Join(h.fb.calls, "|"), "add") {
		t.Fatalf("exit %d calls %q", code, h.fb.calls)
	}
	if !strings.Contains(h.out.String(), "already present: allow in port 80") {
		t.Fatalf("out %q", h.out.String())
	}
}

func TestRunForeignDuplicateIsNoop(t *testing.T) {
	h := newHarness(t, &fakeBackend{foreign: rules(t, "allow in port 80")}, nil)
	if code := h.do(Options{}, "allow port 80"); code != 0 || len(h.fb.calls) != 0 {
		t.Fatalf("exit %d calls %q", code, h.fb.calls)
	}
	if !strings.Contains(h.out.String(), "not managed by sush") {
		t.Fatalf("out %q", h.out.String())
	}
}

func TestRunAllowWarnsWhenNothingDrops(t *testing.T) {
	h := newHarness(t, &fakeBackend{def: map[Direction]Policy{In: PolicyAllow}}, nil)
	h.do(Options{}, "allow in port 80")
	if !strings.Contains(h.err.String(), "nothing is blocking inbound traffic") || !strings.Contains(h.err.String(), "firewall default deny in") {
		t.Fatalf("err %q", h.err.String())
	}
}

func TestRunShadowWarning(t *testing.T) {
	h := newHarness(t, &fakeBackend{foreign: rules(t, "allow in port 80")}, nil)
	h.do(Options{}, "deny in from 5.5.5.5 port 80")
	if e := h.err.String(); !strings.Contains(e, "never matches") || !strings.Contains(e, "allow in port 80") {
		t.Fatalf("err %q", e)
	}
}

const sshConn = "203.0.113.7 5 192.0.2.10 22"

func guardBackend(t *testing.T) *fakeBackend {
	return &fakeBackend{sush: rules(t, "allow in from 203.0.113.0/24 port 22 proto tcp"), addPlan: echoPlan("add")}
}

func TestRunGuardNonInteractiveRefuses(t *testing.T) {
	h := newHarness(t, guardBackend(t), map[string]string{"SSH_CONNECTION": sshConn})
	code := h.do(Options{}, "delete allow in from 203.0.113.0/24 port 22 proto tcp")
	if code != 1 || !strings.Contains(h.err.String(), "--yes") || len(h.run.Applied) != 0 {
		t.Fatalf("exit %d err %q applied %v", code, h.err.String(), h.run.Applied)
	}
}

func TestRunGuardYesAddsSessionRuleFirst(t *testing.T) {
	h := newHarness(t, guardBackend(t), map[string]string{"SSH_CONNECTION": sshConn})
	if code := h.do(Options{Yes: true}, "delete allow in from 203.0.113.0/24 port 22 proto tcp"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	want := []string{"add allow in from 203.0.113.7 port 22 proto tcp", "delete allow in from 203.0.113.0/24 port 22 proto tcp", "persist"}
	if !reflect.DeepEqual(h.fb.calls, want) {
		t.Fatalf("calls %q", h.fb.calls)
	}
}

func TestRunGuardPromptAccept(t *testing.T) {
	h := newHarness(t, guardBackend(t), map[string]string{"SSH_CONNECTION": sshConn})
	h.env.Interactive = true
	h.env.In = strings.NewReader("y\n")
	if code := h.do(Options{}, "delete allow in from 203.0.113.0/24 port 22 proto tcp"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if len(h.fb.calls) < 2 || h.fb.calls[0] != "add allow in from 203.0.113.7 port 22 proto tcp" {
		t.Fatalf("calls %q", h.fb.calls)
	}
}

func TestRunGuardPromptEOFAborts(t *testing.T) {
	h := newHarness(t, &fakeBackend{}, map[string]string{"SSH_CONNECTION": sshConn})
	h.env.Interactive = true
	if code := h.do(Options{}, "default deny in"); code != 1 || len(h.fb.calls) != 0 {
		t.Fatalf("EOF is never a yes: exit %d calls %q", code, h.fb.calls)
	}
}

func TestRunGuardDeclineThenContinue(t *testing.T) {
	h := newHarness(t, guardBackend(t), map[string]string{"SSH_CONNECTION": sshConn})
	h.env.Interactive = true
	h.env.In = strings.NewReader("n\ny\n")
	if code := h.do(Options{}, "delete allow in from 203.0.113.0/24 port 22 proto tcp"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if h.fb.calls[0] != "delete allow in from 203.0.113.0/24 port 22 proto tcp" {
		t.Fatalf("calls %q", h.fb.calls)
	}
}

func TestRunGuardSkipsWhenSessionStaysOpen(t *testing.T) {
	fb := &fakeBackend{sush: rules(t, "allow in port 22 proto tcp")}
	h := newHarness(t, fb, map[string]string{"SSH_CONNECTION": sshConn})
	if code := h.do(Options{}, "default deny in"); code != 0 || strings.Contains(h.err.String(), "lock out") {
		t.Fatalf("exit %d err %q", code, h.err.String())
	}
}

func TestRunDeleteMissing(t *testing.T) {
	h := newHarness(t, &fakeBackend{}, nil)
	if code := h.do(Options{}, "delete allow in port 81"); code != 1 || !strings.Contains(h.err.String(), "no sush rule") {
		t.Fatalf("exit %d err %q", code, h.err.String())
	}
}

func TestRunAskNonInteractive(t *testing.T) {
	h := newHarness(t, &fakeBackend{}, nil)
	h.env.Config.Backend = "ask"
	if code := h.do(Options{}, "allow in port 80"); code != 1 || !strings.Contains(h.err.String(), "needs a terminal") {
		t.Fatalf("exit %d err %q", code, h.err.String())
	}
}

func TestRunAskInteractivePicksNumber(t *testing.T) {
	h := newHarness(t, &fakeBackend{addPlan: echoPlan("x")}, nil)
	h.env.Config.Backend = "ask"
	h.env.Interactive = true
	h.env.In = strings.NewReader("1\n")
	if code := h.do(Options{}, "allow in port 80"); code != 0 {
		t.Fatalf("exit %d err %q", code, h.err.String())
	}
	if !strings.Contains(h.out.String(), "1) nft") {
		t.Fatalf("out %q", h.out.String())
	}
}

func TestRunUsage(t *testing.T) {
	h := newHarness(t, &fakeBackend{}, nil)
	if code := h.do(Options{}, "frobnicate"); code != 2 {
		t.Fatalf("exit %d", code)
	}
	if code := h.do(Options{}, "allow port ssh"); code != 2 || !strings.Contains(h.err.String(), "number") {
		t.Fatalf("exit %d err %q", code, h.err.String())
	}
	if code := h.do(Options{}, "default deny sideways"); code != 2 {
		t.Fatalf("exit %d", code)
	}
	if code := h.do(Options{}, ""); code != 2 {
		t.Fatalf("exit %d", code)
	}
	h.out.Reset()
	if code := h.do(Options{}, "help"); code != 0 || !strings.Contains(h.out.String(), "firewall allow|deny|reject") {
		t.Fatalf("help exit %d out %q", code, h.out.String())
	}
}

func TestRunOptionalFailureWarns(t *testing.T) {
	fb := &fakeBackend{addPlan: Plan{Cmds: []runner.Cmd{{Argv: []string{"systemctl", "enable", "x"}, Optional: true}}}}
	h := newHarness(t, fb, nil)
	h.run.FailApply = map[string]error{"systemctl enable x": errors.New("no systemd")}
	if code := h.do(Options{}, "allow in port 80"); code != 0 || !strings.Contains(h.err.String(), "warning:") {
		t.Fatalf("exit %d err %q", code, h.err.String())
	}
}

func TestRunApplyFailureStops(t *testing.T) {
	fb := &fakeBackend{addPlan: Plan{Cmds: []runner.Cmd{{Argv: []string{"nft", "-f", "-"}}, {Argv: []string{"echo", "never"}}}}}
	h := newHarness(t, fb, nil)
	h.run.FailApply = map[string]error{"nft -f -": errors.New("syntax error")}
	if code := h.do(Options{}, "allow in port 80"); code != 1 || len(h.run.Applied) != 1 || !strings.Contains(h.err.String(), "syntax error") {
		t.Fatalf("exit %d applied %v err %q", code, h.run.Applied, h.err.String())
	}
}

func TestRunList(t *testing.T) {
	h := newHarness(t, &fakeBackend{sush: rules(t, "allow in port 80", "deny out port 25")}, nil)
	if code := h.do(Options{}, "list"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"sush rules:", "1. allow in port 80", "2. deny out port 25", "--- native (fake) ---", "native listing"} {
		if !strings.Contains(h.out.String(), want) {
			t.Errorf("out lacks %q:\n%s", want, h.out.String())
		}
	}
}

func TestRunStatus(t *testing.T) {
	h := newHarness(t, &fakeBackend{}, nil)
	h.env.Facts.Problems = []string{"ufw status: sudo: a password is required"}
	if code := h.do(Options{}, "status"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"distro: Debian (debian)", "candidates:", "  nft: installed", "backend: fake", "default in: deny", "default out: allow"} {
		if !strings.Contains(h.out.String(), want) {
			t.Errorf("out lacks %q:\n%s", want, h.out.String())
		}
	}
	if !strings.Contains(h.err.String(), "warning: ufw status: sudo") {
		t.Errorf("err %q", h.err.String())
	}
	// Selection failures still exit 0 and say why.
	h = newHarness(t, &fakeBackend{}, nil)
	h.env.Config.Backend = "auto"
	h.env.Facts.Bins = map[string]bool{}
	if code := h.do(Options{}, "status"); code != 0 || !strings.Contains(h.out.String(), "backend: none (no firewall tool") {
		t.Fatalf("exit %d out %q", code, h.out.String())
	}
}

func TestRunStatusShowsSelectionWarnings(t *testing.T) {
	h := newHarness(t, &fakeBackend{}, nil)
	h.env.Config.Backend = "auto"
	h.env.Facts.IptDrops = []string{"iptables-nft"}
	h.env.Facts.Bins["iptables-nft"] = true
	h.env.Facts.NftJSON = nftFixture(t, "sush-own")
	h.do(Options{}, "status")
	if !strings.Contains(h.err.String(), "warning: other rulesets also drop traffic: iptables-nft") {
		t.Fatalf("err %q out %q", h.err.String(), h.out.String())
	}
}

func (f *fakeBackend) Promote(r Rule) (Plan, error) {
	f.calls = append(f.calls, "promote "+r.String())
	return Plan{}, nil
}

// An SSH session whose SSH_CONNECTION sush cannot see (sudo dropped it and
// the parent processes cannot be read): the guard cannot tell whether the
// change locks the session out, so it treats it as unknown instead of
// silently letting it through.
func TestRunGuardHiddenSSHSession(t *testing.T) {
	hidden := func(h *harness) *harness {
		h.env.UnderSSH = func() bool { return true }
		return h
	}
	h := hidden(newHarness(t, &fakeBackend{}, nil))
	if code := h.do(Options{}, "default deny in"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(h.err.String(), "cannot read SSH_CONNECTION") || !strings.Contains(h.err.String(), "--yes") {
		t.Fatalf("err %q", h.err.String())
	}
	if len(h.fb.calls) != 0 {
		t.Fatalf("calls %q", h.fb.calls)
	}

	h = hidden(newHarness(t, &fakeBackend{sush: rules(t, "allow in port 22 proto tcp")}, nil))
	if code := h.do(Options{}, "delete allow in port 22 proto tcp"); code != 1 {
		t.Fatalf("delete: exit %d", code)
	}

	h = hidden(newHarness(t, &fakeBackend{}, nil))
	if code := h.do(Options{Yes: true}, "default deny in"); code != 0 || !strings.Contains(h.err.String(), "cannot read SSH_CONNECTION") {
		t.Fatalf("--yes: exit %d err %q", code, h.err.String())
	}

	// Not a risky change: no warning.
	h = hidden(newHarness(t, &fakeBackend{}, nil))
	h.do(Options{}, "allow in port 80")
	if strings.Contains(h.err.String(), "SSH_CONNECTION") {
		t.Fatalf("allow: %q", h.err.String())
	}
	// The variable is visible: the normal guard runs, no such warning.
	h = hidden(newHarness(t, guardBackend(t), map[string]string{"SSH_CONNECTION": sshConn}))
	h.do(Options{}, "default deny in")
	if strings.Contains(h.err.String(), "cannot read SSH_CONNECTION") {
		t.Fatalf("visible: %q", h.err.String())
	}
}
