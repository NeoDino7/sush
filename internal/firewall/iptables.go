package firewall

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/NeoDino7/sush/internal/detect"
	"github.com/NeoDino7/sush/internal/runner"
)

// Iptables writes sush rules into the SUSH-INPUT / SUSH-OUTPUT chains of
// one iptables variant (v4 and v6 binaries, e.g. iptables-legacy).
type Iptables struct {
	r      runner.Runner
	v4, v6 string
	distro detect.Family
	bins   map[string]bool
}

// NewIptables returns the iptables backend for the given binaries.
func NewIptables(r runner.Runner, v4, v6 string, distro detect.Family, bins map[string]bool) *Iptables {
	return &Iptables{r: r, v4: v4, v6: v6, distro: distro, bins: bins}
}

func (t *Iptables) Name() string { return "iptables" }

func iptChains(d Direction) (sush, parent string) {
	if d == Out {
		return "SUSH-OUTPUT", "OUTPUT"
	}
	return "SUSH-INPUT", "INPUT"
}

// binsFor lists the binaries a rule of this family goes to.
func (t *Iptables) binsFor(f Family) []string {
	var out []string
	if f != IPv6 && t.v4 != "" {
		out = append(out, t.v4)
	}
	if f != IPv4 && t.v6 != "" {
		out = append(out, t.v6)
	}
	return out
}

func (t *Iptables) all() []string { return t.binsFor(AnyFamily) }

func (t *Iptables) query(argv ...string) (string, error) {
	return t.r.Query(runner.Cmd{Argv: argv})
}

// lines returns the non-comment lines of `<bin> -S <chain>`.
func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// iptCatchAll reports whether an `-A` line drops or rejects everything that
// reaches it (see detect.IptCatchAll).
func iptCatchAll(line string) bool { return detect.IptCatchAll(line) }

// lastVerdictLine returns the 1-based index of the last -A line on parent
// that has a -j target, and that line.
func lastVerdictLine(rules []string, parent string) (int, string) {
	idx, n, last := 0, 0, ""
	for _, l := range rules {
		w := strings.Fields(l)
		if len(w) < 2 || w[0] != "-A" || w[1] != parent {
			continue
		}
		n++
		if strings.Contains(" "+l+" ", " -j ") {
			idx, last = n, l
		}
	}
	return idx, last
}

// setup returns the commands that create the sush chain and the jump.
func (t *Iptables) setup(bin string, d Direction) ([]runner.Cmd, error) {
	chain, parent := iptChains(d)
	var cmds []runner.Cmd
	if _, err := t.query(bin, "-S", chain); err != nil {
		base := func(m ...string) runner.Cmd {
			argv := append([]string{bin, "-A", chain}, m...)
			return runner.Cmd{Argv: append(argv, "-m", "comment", "--comment", "sush-base", "-j", "ACCEPT")}
		}
		cmds = append(cmds,
			runner.Cmd{Argv: []string{bin, "-N", chain}},
			base("-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED"),
		)
		for _, m := range iptBaseMatches(bin == t.v6, d) {
			cmds = append(cmds, base(m...))
		}
	}
	out, err := t.query(bin, "-S", parent)
	if err != nil {
		return nil, fmt.Errorf("read %s %s: %v", bin, parent, err)
	}
	rules := lines(out)
	for _, l := range rules {
		if strings.HasPrefix(l, "-A "+parent+" ") && strings.HasSuffix(l, "-j "+chain) {
			return cmds, nil
		}
	}
	if i, l := lastVerdictLine(rules, parent); i > 0 && iptCatchAll(l) {
		cmds = append(cmds, runner.Cmd{Argv: []string{bin, "-I", parent, strconv.Itoa(i), "-j", chain}})
	} else {
		cmds = append(cmds, runner.Cmd{Argv: []string{bin, "-A", parent, "-j", chain}})
	}
	return cmds, nil
}

// ruleCmds renders the rule for one binary with op -A, -D or -R (for -R
// insert the rule number after the chain), tagged with comment.
func ruleCmds(bin, op string, r Rule, comment string) []runner.Cmd {
	chain, _ := iptChains(r.Dir)
	head := []string{bin, op, chain}
	if r.From.IsValid() {
		head = append(head, "-s", r.From.String())
	}
	if r.To.IsValid() {
		head = append(head, "-d", r.To.String())
	}
	target := map[Action]string{Allow: "ACCEPT", Deny: "DROP", Reject: "REJECT"}[r.Action]
	tail := []string{"-m", "comment", "--comment", comment, "-j", target}
	l4 := r.L4()
	if l4 == nil {
		return []runner.Cmd{{Argv: append(head, tail...)}}
	}
	ports := strings.ReplaceAll(r.PortsString(), "-", ":")
	var cmds []runner.Cmd
	for _, p := range l4 {
		argv := append(append([]string{}, head...), "-p", p)
		switch {
		case len(r.Ports) == 1:
			argv = append(argv, "--dport", ports)
		case len(r.Ports) > 1:
			argv = append(argv, "-m", "multiport", "--dports", ports)
		}
		cmds = append(cmds, runner.Cmd{Argv: append(argv, tail...)})
	}
	return cmds
}

func (t *Iptables) Add(r Rule, temp bool) (Plan, error) {
	var p Plan
	for _, bin := range t.binsFor(r.Family()) {
		cmds, err := t.setup(bin, r.Dir)
		if err != nil {
			return Plan{}, err
		}
		p.Cmds = append(p.Cmds, cmds...)
		p.Cmds = append(p.Cmds, ruleCmds(bin, "-A", r, tagFor(r, temp))...)
	}
	if len(p.Cmds) == 0 {
		return p, fmt.Errorf("no %s binary for an %s rule", "iptables", r.Family())
	}
	return p, nil
}

// iptComment extracts the --comment value of an -S line ("" if none).
func iptComment(line string) string {
	i := strings.Index(line, "--comment ")
	if i < 0 {
		return ""
	}
	s := line[i+len("--comment "):]
	if !strings.HasPrefix(s, `"`) {
		return strings.Fields(s)[0]
	}
	var b strings.Builder
	for j := 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			if j+1 < len(s) {
				j++
				b.WriteByte(s[j])
			}
		case '"':
			return b.String()
		default:
			b.WriteByte(s[j])
		}
	}
	return b.String()
}

// iptTagged is one tagged line of a sush chain: its rule (Temp from the
// tag) and its 1-based position among the chain's rules.
type iptTagged struct {
	rule Rule
	pos  int
}

// taggedLines returns the tagged lines of one chain of one binary.
func (t *Iptables) taggedLines(bin, chain string) []iptTagged {
	out, err := t.query(bin, "-S", chain)
	if err != nil {
		return nil
	}
	var res []iptTagged
	pos := 0
	for _, l := range lines(out) {
		if !strings.HasPrefix(l, "-A "+chain+" ") {
			continue
		}
		pos++
		if r, ok := parseTag(iptComment(l)); ok {
			res = append(res, iptTagged{r, pos})
		}
	}
	return res
}

// tagged returns the rules tagged in one chain of one binary, one per rule
// (a tcp+udp rule has two lines).
func (t *Iptables) tagged(bin, chain string) []Rule {
	var rules []Rule
	seen := map[string]bool{}
	for _, x := range t.taggedLines(bin, chain) {
		if !seen[x.rule.String()] {
			seen[x.rule.String()] = true
			rules = append(rules, x.rule)
		}
	}
	return rules
}

func (t *Iptables) Rules() (sush, foreign []Rule, err error) {
	seen := map[string]bool{}
	for _, d := range []Direction{In, Out} {
		chain, _ := iptChains(d)
		for _, bin := range t.all() {
			for _, r := range t.tagged(bin, chain) {
				if !seen[r.String()] {
					seen[r.String()] = true
					sush = append(sush, r)
				}
			}
		}
	}
	fseen := map[string]bool{}
	for _, d := range []Direction{In, Out} {
		for _, bin := range t.all() {
			for _, r := range t.foreign(bin, d) {
				if !fseen[r.String()] {
					fseen[r.String()] = true
					foreign = append(foreign, r)
				}
			}
		}
	}
	return sush, foreign, nil
}

func (t *Iptables) Delete(r Rule, temp bool) (Plan, error) {
	chain, _ := iptChains(r.Dir)
	var p Plan
	for _, bin := range t.binsFor(r.Family()) {
		if have, ok := find(t.tagged(bin, chain), r); ok {
			// -D matches the whole rule, comment included.
			p.Cmds = append(p.Cmds, ruleCmds(bin, "-D", r, tagFor(r, have.Temp))...)
		}
	}
	if len(p.Cmds) == 0 {
		return p, fmt.Errorf("no sush rule %q", r.String())
	}
	return p, nil
}

// Promote replaces (-R, same position) each temp-tagged line of r with the
// permanently tagged rule.
func (t *Iptables) Promote(r Rule) (Plan, error) {
	chain, _ := iptChains(r.Dir)
	var p Plan
	for _, bin := range t.binsFor(r.Family()) {
		var pos []int
		for _, x := range t.taggedLines(bin, chain) {
			if x.rule.Temp && x.rule.String() == r.String() {
				pos = append(pos, x.pos)
			}
		}
		cmds := ruleCmds(bin, "-R", r, tagFor(r, false))
		if len(pos) != len(cmds) {
			continue
		}
		for i, c := range cmds {
			argv := append(append(append([]string{}, c.Argv[:3]...), strconv.Itoa(pos[i])), c.Argv[3:]...)
			p.Cmds = append(p.Cmds, runner.Cmd{Argv: argv})
		}
	}
	if len(p.Cmds) == 0 {
		return p, fmt.Errorf("no --temp sush rule %q", r.String())
	}
	return p, nil
}

func (t *Iptables) Default(d Direction) (Policy, error) {
	_, parent := iptChains(d)
	bins := t.all()
	if len(bins) == 0 {
		return PolicyAllow, fmt.Errorf("no iptables binary")
	}
	out, err := t.query(bins[0], "-S", parent)
	if err != nil {
		return PolicyAllow, fmt.Errorf("read %s %s: %v", bins[0], parent, err)
	}
	rules := lines(out)
	for _, l := range rules {
		if l == "-P "+parent+" DROP" {
			return PolicyDeny, nil
		}
	}
	if i, l := lastVerdictLine(rules, parent); i > 0 && iptCatchAll(l) {
		return PolicyDeny, nil
	}
	return PolicyAllow, nil
}

func (t *Iptables) SetDefault(pol Policy, d Direction, temp bool) (Plan, error) {
	if temp {
		return Plan{}, errTempDefault("iptables")
	}
	_, parent := iptChains(d)
	target := "ACCEPT"
	if pol == PolicyDeny {
		target = "DROP"
	}
	var p Plan
	for _, bin := range t.all() {
		cmds, err := t.setup(bin, d)
		if err != nil {
			return Plan{}, err
		}
		p.Cmds = append(p.Cmds, cmds...)
		p.Cmds = append(p.Cmds, runner.Cmd{Argv: []string{bin, "-P", parent, target}})
		if pol == PolicyAllow {
			out, _ := t.query(bin, "-S", parent)
			if i, l := lastVerdictLine(lines(out), parent); i > 0 && iptCatchAll(l) {
				p.Warnings = append(p.Warnings, fmt.Sprintf("%s %s ends with %q, so it still rejects what no rule allows", bin, parent, l))
			}
		}
	}
	return p, nil
}

func (t *Iptables) saveTo(bin, file string) (runner.Cmd, error) {
	out, err := t.query(bin + "-save")
	if err != nil {
		return runner.Cmd{}, fmt.Errorf("%s-save: %v", bin, err)
	}
	// Rules added with --temp stay out of the saved file.
	var keep []string
	for _, l := range strings.Split(out, "\n") {
		if !strings.Contains(l, `--comment "`+tempTagPrefix) && !strings.Contains(l, "--comment "+tempTagPrefix) {
			keep = append(keep, l)
		}
	}
	return runner.Cmd{Argv: []string{"tee", file}, Stdin: strings.Join(keep, "\n")}, nil
}

func (t *Iptables) Persist() (Plan, error) {
	var p Plan
	files := map[detect.Family][2]string{
		// The files iptables-persistent (netfilter-persistent) loads at boot;
		// written here rather than with `netfilter-persistent save` so that
		// --temp rules stay out and the variant sush uses is the one saved.
		detect.Debian: {"/etc/iptables/rules.v4", "/etc/iptables/rules.v6"},
		detect.RHEL:   {"/etc/sysconfig/iptables", "/etc/sysconfig/ip6tables"},
		detect.Arch:   {"/etc/iptables/iptables.rules", "/etc/iptables/ip6tables.rules"},
	}
	switch t.distro {
	case detect.Debian:
		if !t.bins["netfilter-persistent"] {
			p.Warnings = append(p.Warnings, "install iptables-persistent to keep these rules after reboot; until then they last until reboot")
			return p, nil
		}
	case detect.RHEL:
		if _, err := t.query("test", "-f", "/etc/sysconfig/iptables-config"); err != nil {
			p.Warnings = append(p.Warnings, "install iptables-services to keep these rules after reboot; until then they last until reboot")
			return p, nil
		}
	case detect.Arch:
	default:
		p.Warnings = append(p.Warnings, "unknown distro: rules are active now but will not survive a reboot")
		return p, nil
	}
	f := files[t.distro]
	for i, bin := range []string{t.v4, t.v6} {
		if bin == "" {
			continue
		}
		c, err := t.saveTo(bin, f[i])
		if err != nil {
			return Plan{}, err
		}
		p.Cmds = append(p.Cmds, c)
	}
	if t.bins["systemctl"] && t.distro != detect.Debian {
		p.Cmds = append(p.Cmds, runner.Cmd{Argv: []string{"systemctl", "enable", "iptables", "ip6tables"}, Optional: true})
	}
	return p, nil
}

func (t *Iptables) List() (string, error) {
	var b strings.Builder
	for _, bin := range t.all() {
		out, err := t.query(bin, "-S")
		if err != nil {
			return b.String(), err
		}
		fmt.Fprintf(&b, "# %s -S\n%s", bin, out)
	}
	return b.String(), nil
}

// iptBaseMatches are the baseline accepts after ESTABLISHED,RELATED (see
// baseRules in nft.go; the same set, one rule per ICMP type).
func iptBaseMatches(v6 bool, d Direction) [][]string {
	if d == Out {
		if v6 {
			return [][]string{{"-o", "lo"}, {"-p", "ipv6-icmp"}, {"-p", "udp", "-m", "udp", "--sport", "546", "--dport", "547"}}
		}
		return [][]string{{"-o", "lo"}, {"-p", "icmp"}, {"-p", "udp", "-m", "udp", "--sport", "68", "--dport", "67"}}
	}
	out := [][]string{{"-i", "lo"}}
	if !v6 {
		for _, ty := range []string{"destination-unreachable", "time-exceeded", "parameter-problem", "echo-request"} {
			out = append(out, []string{"-p", "icmp", "-m", "icmp", "--icmp-type", ty})
		}
		return append(out, []string{"-p", "udp", "-m", "udp", "--sport", "67", "--dport", "68"})
	}
	icmp6 := func(ty string, extra ...string) []string {
		return append([]string{"-p", "ipv6-icmp", "-m", "icmp6", "--icmpv6-type", ty}, extra...)
	}
	for _, ty := range []string{"destination-unreachable", "packet-too-big", "time-exceeded", "parameter-problem", "echo-request"} {
		out = append(out, icmp6(ty))
	}
	for _, ty := range []string{"router-solicitation", "router-advertisement", "neighbour-solicitation", "neighbour-advertisement"} {
		out = append(out, icmp6(ty, "-m", "hl", "--hl-eq", "255"))
	}
	for _, ty := range []string{"130", "131", "132", "143"} { // MLD query, report, done, v2 report
		out = append(out, append([]string{"-s", "fe80::/10"}, icmp6(ty)...))
	}
	return append(out, []string{"-s", "fe80::/10", "-p", "udp", "-m", "udp", "--sport", "547", "--dport", "546"})
}
