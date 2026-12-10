package firewall

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/NeoDino7/sush/internal/config"
	"github.com/NeoDino7/sush/internal/detect"
	"github.com/NeoDino7/sush/internal/runner"
)

// Options are the global flags.
type Options struct {
	DryRun, Temp, Yes bool
	Backend           string
}

// Env is everything Run needs from the outside world.
type Env struct {
	Runner runner.Runner
	Facts  detect.Facts
	// Gather, when set, fills Facts the first time a backend is needed, so
	// syntax errors are reported before any sudo prompt or probe.
	Gather func() detect.Facts
	Config config.Config
	Getenv func(string) string
	In     io.Reader
	Out    io.Writer
	Err    io.Writer
	// Interactive means a person can answer prompts on In.
	Interactive bool
	// NewBackend builds a backend by name; nil means the real NewBackend.
	NewBackend func(name string) (Backend, error)
	// UnderSSH reports whether an sshd process started this one, for when
	// SSH_CONNECTION is out of reach; nil means it cannot tell.
	UnderSSH func() bool
}

// Usage is the firewall command reference.
const Usage = `usage:
  firewall allow|deny|reject [in|out] [from ADDR] [to ADDR] [port PORTS] [proto tcp|udp|any]
  firewall delete <rule, as it was added>
  firewall default deny|allow in|out
  firewall list
  firewall status
  firewall help

  ADDR is an IPv4 or IPv6 address or CIDR, or any. PORTS is 53, 80,443 or
  8000-8100. A port without proto means tcp and udp.

flags (anywhere on the line):
  --dry-run        print the native commands, change nothing
  --temp           runtime only, gone after a reboot or reload
  --yes            answer the SSH lockout prompt with yes
  --backend NAME   auto, ask, ufw, firewalld, nft or iptables
`

type cmd struct {
	o   Options
	e   Env
	in  *bufio.Reader
	b   Backend
	ses Session
	ssh bool
	// hidden: an SSH session without a readable SSH_CONNECTION.
	hidden bool
}

func (c *cmd) say(format string, a ...any) { fmt.Fprintf(c.e.Out, format+"\n", a...) }
func (c *cmd) warn(format string, a ...any) {
	fmt.Fprintf(c.e.Err, "warning: "+format+"\n", a...)
}
func (c *cmd) fail(code int, format string, a ...any) int {
	fmt.Fprintf(c.e.Err, format+"\n", a...)
	return code
}

// Run executes one firewall command (the words after `firewall`) and
// returns the exit code: 0 done, 1 failed or refused, 2 usage error.
func Run(args []string, o Options, e Env) int {
	if e.Getenv == nil {
		e.Getenv = func(string) string { return "" }
	}
	if e.In == nil {
		e.In = strings.NewReader("")
	}
	c := &cmd{o: o, e: e, in: bufio.NewReader(e.In)}
	if len(args) == 0 {
		fmt.Fprint(e.Err, Usage)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprint(e.Out, Usage)
		return 0
	case "allow", "deny", "reject":
		r, err := ParseRule(args)
		if err != nil {
			return c.fail(2, "%v", err)
		}
		return c.add(r)
	case "delete":
		r, err := ParseRule(args[1:])
		if err != nil {
			return c.fail(2, "%v", err)
		}
		return c.del(r)
	case "default":
		pol, d, err := parseDefault(args[1:])
		if err != nil {
			return c.fail(2, "%v", err)
		}
		return c.setDefault(pol, d)
	case "list":
		if len(args) > 1 {
			return c.fail(2, "list takes no arguments")
		}
		return c.list()
	case "status":
		if len(args) > 1 {
			return c.fail(2, "status takes no arguments")
		}
		return c.status()
	}
	fmt.Fprintf(e.Err, "unknown firewall command %q\n%s", args[0], Usage)
	return 2
}

func parseDefault(words []string) (Policy, Direction, error) {
	const want = "expected: firewall default deny|allow in|out"
	if len(words) != 2 {
		return 0, 0, errors.New(want)
	}
	var pol Policy
	switch words[0] {
	case "deny":
		pol = PolicyDeny
	case "allow":
		pol = PolicyAllow
	default:
		return 0, 0, fmt.Errorf("unknown policy %q; %s", words[0], want)
	}
	switch words[1] {
	case "in", "input", "incoming":
		return pol, In, nil
	case "out", "output", "outgoing":
		return pol, Out, nil
	}
	return 0, 0, fmt.Errorf("unknown direction %q; %s", words[1], want)
}

func (c *cmd) gather() {
	if c.e.Gather != nil {
		c.e.Facts = c.e.Gather()
		c.e.Gather = nil
	}
}

func (c *cmd) mode() string {
	if c.o.Backend != "" {
		return c.o.Backend
	}
	return c.e.Config.Backend
}

func (c *cmd) choose() (Choice, error) {
	c.gather()
	rs, err := ParseNftJSON(c.e.Facts.NftJSON)
	if err != nil {
		c.warn("%v", err)
	}
	return Choose(c.mode(), c.e.Facts, rs, c.ask)
}

func (c *cmd) build(name string) (Backend, error) {
	if c.e.NewBackend != nil {
		return c.e.NewBackend(name)
	}
	return NewBackend(name, c.e.Facts, c.e.Runner)
}

// setup selects the backend, prints the header and the selection warnings.
func (c *cmd) setup() bool {
	ch, err := c.choose()
	if err == nil {
		c.b, err = c.build(ch.Name)
	}
	if err != nil {
		fmt.Fprintln(c.e.Err, err)
		for _, p := range c.e.Facts.Problems {
			c.warn("%s", p)
		}
		return false
	}
	c.say("distro: %s · backend: %s (%s)", c.e.Facts.Distro.Family, c.b.Name(), ch.Why)
	for _, w := range ch.Warnings {
		c.warn("%s", w)
	}
	c.ses, c.ssh = SessionFromEnv(c.e.Getenv)
	c.hidden = !c.ssh && c.e.UnderSSH != nil && c.e.UnderSSH()
	return true
}

// readLine reads one answer; ok is false at end of input with no answer,
// which callers treat as "no" whatever the prompt's default.
func (c *cmd) readLine() (string, bool) {
	s, err := c.in.ReadString('\n')
	s = strings.TrimSpace(s)
	if err != nil && s == "" {
		return "", false
	}
	return s, true
}

func (c *cmd) prompt(q string) (string, bool) {
	fmt.Fprint(c.e.Out, q)
	return c.readLine()
}

func (c *cmd) ask(cands []Candidate, def Choice) (string, error) {
	if !c.e.Interactive {
		return "", errors.New("backend = ask needs a terminal; use --backend")
	}
	if len(cands) == 0 {
		return "", errors.New("no firewall tool found (need nft, iptables, ufw or firewalld)")
	}
	c.say("firewall backends on this host:")
	for i, x := range cands {
		c.say("  %d) %s: %s", i+1, x.Name, x.State)
	}
	q := "pick a number: "
	if def.Name != "" {
		q = fmt.Sprintf("pick a number [%s]: ", def.Name)
	}
	ans, ok := c.prompt(q)
	switch {
	case !ok:
		return "", errors.New("aborted")
	case ans == "" && def.Name != "":
		return def.Name, nil
	}
	if n, err := strconv.Atoi(ans); err == nil && n >= 1 && n <= len(cands) {
		return cands[n-1].Name, nil
	}
	for _, x := range cands {
		if x.Name == ans {
			return ans, nil
		}
	}
	return "", fmt.Errorf("%q is not one of the listed backends", ans)
}

func has(rules []Rule, r Rule) bool {
	for _, x := range rules {
		if x.String() == r.String() {
			return true
		}
	}
	return false
}

func without1(rules []Rule, r Rule) []Rule {
	var out []Rule
	for _, x := range rules {
		if x.String() != r.String() {
			out = append(out, x)
		}
	}
	return out
}

// apply runs a plan: its warnings first, then each command. A failing
// Optional command is a warning; any other failure stops the run.
func (c *cmd) apply(p Plan) bool {
	for _, w := range p.Warnings {
		c.warn("%s", w)
	}
	for _, x := range p.Cmds {
		if err := c.e.Runner.Apply(x); err != nil {
			if x.Optional {
				c.warn("%s: %v", x, err)
				continue
			}
			fmt.Fprintf(c.e.Err, "%s: %v\n", x, err)
			return false
		}
	}
	return true
}

// finish persists (unless --temp) and prints the closing line.
func (c *cmd) finish() int {
	if !c.o.Temp {
		p, err := c.b.Persist()
		if err != nil {
			return c.fail(1, "%v", err)
		}
		if !c.apply(p) {
			return 1
		}
	}
	if c.o.DryRun {
		c.say("dry run: nothing changed")
	} else {
		c.say("ok")
	}
	return 0
}

type guardResult int

const (
	proceed guardResult = iota
	addSession
	stop
)

// permanent drops the rules added with --temp: the rule set after a reboot.
func permanent(rules []Rule) []Rule {
	var out []Rule
	for _, r := range rules {
		if !r.Temp {
			out = append(out, r)
		}
	}
	return out
}

// states are the sush rule sets a change has to keep the session alive in:
// the live one, and for a permanent change also the one after a reboot.
func (c *cmd) states(sush []Rule) [][]Rule {
	if c.o.Temp {
		return [][]Rule{sush}
	}
	return [][]Rule{sush, permanent(sush)}
}

// guard checks whether the SSH session survives the change. after builds
// the full rule list once the change is made from a sush rule set, def is
// the default policy then, and removed the rule being deleted (if any).
func (c *cmd) guard(sush []Rule, after func([]Rule) []Rule, def Policy, defKnown bool, removed *Rule) guardResult {
	if c.hidden {
		return c.guardHidden()
	}
	if !c.ssh {
		return proceed
	}
	safe := true
	for _, s := range c.states(sush) {
		if Simulate(after(s), def, defKnown, c.ses) != Allowed {
			safe = false
		}
	}
	if safe {
		return proceed
	}
	c.warn("this change may lock out your SSH session from %s (port %d)", c.ses.Client, c.ses.Port)
	sr := SessionRule(c.ses)
	// A --temp session rule does not count for a permanent change: it is
	// gone after a reboot, so it is offered again (and then made permanent).
	kept := sush
	if !c.o.Temp {
		kept = permanent(sush)
	}
	offer := !has(kept, sr) && (removed == nil || removed.String() != sr.String())
	switch {
	case c.o.Yes || c.o.DryRun:
		if offer {
			return addSession
		}
		return proceed
	case !c.e.Interactive && offer:
		fmt.Fprintf(c.e.Err, "refusing without a terminal; re-run with --yes to add %q first\n", sr)
		return stop
	case !c.e.Interactive:
		fmt.Fprintln(c.e.Err, "refusing without a terminal; re-run with --yes to continue anyway")
		return stop
	}
	if offer {
		ans, ok := c.prompt(fmt.Sprintf("Add %q first? [Y/n] ", sr.String()))
		if !ok {
			fmt.Fprintln(c.e.Err, "aborted")
			return stop
		}
		if a := strings.ToLower(ans); a == "" || a == "y" || a == "yes" {
			return addSession
		}
	}
	ans, _ := c.prompt("Continue anyway? [y/N] ")
	if a := strings.ToLower(ans); a == "y" || a == "yes" {
		return proceed
	}
	fmt.Fprintln(c.e.Err, "aborted")
	return stop
}

// runGuard applies the guard's outcome: adds the session rule when chosen,
// or makes a --temp copy of it permanent.
func (c *cmd) runGuard(g guardResult, sush []Rule) bool {
	switch g {
	case stop:
		return false
	case addSession:
		sr := SessionRule(c.ses)
		var p Plan
		var err error
		if have, ok := find(sush, sr); ok && have.Temp && !c.o.Temp {
			c.say("making it permanent first: %s", sr)
			p, err = c.b.Promote(sr)
		} else {
			c.say("adding %q first", sr.String())
			p, err = c.b.Add(sr, c.o.Temp)
		}
		if err != nil {
			fmt.Fprintln(c.e.Err, err)
			return false
		}
		return c.apply(p)
	}
	return true
}

func (c *cmd) policy(d Direction) (Policy, bool) {
	p, err := c.b.Default(d)
	if err != nil {
		c.warn("cannot read the default %s policy: %v", d, err)
		return PolicyAllow, false
	}
	return p, true
}

func (c *cmd) add(r Rule) int {
	if !c.setup() {
		return 1
	}
	sush, foreign, err := c.b.Rules()
	if err != nil {
		return c.fail(1, "%v", err)
	}
	if have, ok := find(sush, r); ok {
		if have.Temp && !c.o.Temp {
			c.say("making it permanent: %s", r)
			p, err := c.b.Promote(r)
			if err != nil {
				return c.fail(1, "%v", err)
			}
			if !c.apply(p) {
				return 1
			}
			return c.finish()
		}
		c.say("already present: %s", r)
		if c.o.Temp {
			return 0
		}
		// Save again: an earlier save may have failed.
		return c.finish()
	}
	if has(foreign, r) {
		c.say("already present (not managed by sush): %s", r)
		return 0
	}
	earlier := append(append([]Rule{}, foreign...), sush...)
	if x, ok := Shadowing(earlier, r); ok {
		c.warn("this rule never matches: earlier rule %q already covers it", x.String())
	} else if x, ok := PartlyDecided(earlier, r); ok {
		c.warn("earlier rule %q already decides part of the traffic this rule matches", x.String())
	}
	def, known := c.policy(r.Dir)
	if r.Action == Allow && known && def == PolicyAllow {
		c.warn("nothing is blocking %sbound traffic, so this allow changes nothing until you run: firewall default deny %s", r.Dir, r.Dir)
	}
	if r.Action != Allow && r.Dir == In {
		after := func(s []Rule) []Rule { return append(append(append([]Rule{}, foreign...), s...), r) }
		if !c.runGuard(c.guard(sush, after, def, known, nil), sush) {
			return 1
		}
	}
	p, err := c.b.Add(r, c.o.Temp)
	if err != nil {
		return c.fail(1, "%v", err)
	}
	if !c.apply(p) {
		return 1
	}
	return c.finish()
}

func (c *cmd) del(r Rule) int {
	if !c.setup() {
		return 1
	}
	sush, foreign, err := c.b.Rules()
	if err != nil {
		return c.fail(1, "%v", err)
	}
	if !has(sush, r) {
		return c.fail(1, "no sush rule %q (see firewall list)", r.String())
	}
	if r.Action == Allow && r.Dir == In && (c.ssh || c.hidden) {
		def, known := c.policy(In)
		after := func(s []Rule) []Rule { return append(append([]Rule{}, foreign...), without1(s, r)...) }
		if !c.runGuard(c.guard(sush, after, def, known, &r), sush) {
			return 1
		}
	}
	p, err := c.b.Delete(r, c.o.Temp)
	if err != nil {
		return c.fail(1, "%v", err)
	}
	if !c.apply(p) {
		return 1
	}
	return c.finish()
}

func (c *cmd) setDefault(pol Policy, d Direction) int {
	if !c.setup() {
		return 1
	}
	if pol == PolicyDeny && d == In && (c.ssh || c.hidden) {
		sush, foreign, err := c.b.Rules()
		if err != nil {
			return c.fail(1, "%v", err)
		}
		after := func(s []Rule) []Rule { return append(append([]Rule{}, foreign...), s...) }
		if !c.runGuard(c.guard(sush, after, PolicyDeny, true, nil), sush) {
			return 1
		}
	}
	p, err := c.b.SetDefault(pol, d, c.o.Temp)
	if err != nil {
		return c.fail(1, "%v", err)
	}
	if !c.apply(p) {
		return 1
	}
	return c.finish()
}

func (c *cmd) list() int {
	if !c.setup() {
		return 1
	}
	sush, _, err := c.b.Rules()
	if err != nil {
		return c.fail(1, "%v", err)
	}
	sort.SliceStable(sush, func(i, j int) bool { return sush[i].Dir < sush[j].Dir })
	c.say("sush rules:")
	if len(sush) == 0 {
		c.say("  (none)")
	}
	for i, r := range sush {
		c.say("  %d. %s", i+1, r)
	}
	c.say("--- native (%s) ---", c.b.Name())
	out, err := c.b.List()
	fmt.Fprint(c.e.Out, out)
	if out != "" && !strings.HasSuffix(out, "\n") {
		fmt.Fprintln(c.e.Out)
	}
	if err != nil {
		return c.fail(1, "%v", err)
	}
	return 0
}

func (c *cmd) status() int {
	c.gather()
	f := c.e.Facts
	c.say("distro: %s (%s)", f.Distro.Name, f.Distro.Family)
	rs, err := ParseNftJSON(f.NftJSON)
	if err != nil {
		c.warn("%v", err)
	}
	c.say("candidates:")
	cands := Candidates(f, rs)
	if len(cands) == 0 {
		c.say("  (none)")
	}
	for _, x := range cands {
		c.say("  %s: %s", x.Name, x.State)
	}
	ch, err := Choose(c.mode(), f, rs, c.ask)
	if err == nil {
		c.b, err = c.build(ch.Name)
	}
	if err != nil {
		c.say("backend: none (%v)", err)
	} else {
		c.say("backend: %s (%s)", c.b.Name(), ch.Why)
		for _, d := range []Direction{In, Out} {
			if p, err := c.b.Default(d); err != nil {
				c.say("default %s: unknown (%v)", d, err)
			} else {
				c.say("default %s: %s", d, p)
			}
		}
		for _, w := range ch.Warnings {
			c.warn("%s", w)
		}
	}
	for _, p := range f.Problems {
		c.warn("%s", p)
	}
	return 0
}

// guardHidden handles an SSH session whose client sush cannot see: the
// outcome is unknown, so it asks (or needs --yes) like any unknown verdict,
// but has no narrow rule to offer.
func (c *cmd) guardHidden() guardResult {
	c.warn("this looks like an SSH session, but sush cannot read SSH_CONNECTION (sudo dropped it and the processes above cannot be read), so it cannot tell whether this change locks you out; keep it with: sudo --preserve-env=SSH_CONNECTION")
	switch {
	case c.o.Yes || c.o.DryRun:
		return proceed
	case !c.e.Interactive:
		fmt.Fprintln(c.e.Err, "refusing without a terminal; re-run with --yes to continue anyway")
		return stop
	}
	ans, _ := c.prompt("Continue anyway? [y/N] ")
	if a := strings.ToLower(ans); a == "y" || a == "yes" {
		return proceed
	}
	fmt.Fprintln(c.e.Err, "aborted")
	return stop
}
