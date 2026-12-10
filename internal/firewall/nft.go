package firewall

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/NeoDino7/sush/internal/detect"
	"github.com/NeoDino7/sush/internal/runner"
)

// Nft writes sush rules straight into nftables. sush owns the regular chains
// sush_in and sush_out; they live in the one foreign table that already
// drops traffic on the hook (host mode), or in sush's own `inet sush` table.
type Nft struct {
	r            runner.Runner
	distro       detect.Family
	hasSystemctl bool
}

// NewNft returns the nft backend.
func NewNft(r runner.Runner, distro detect.Family, hasSystemctl bool) *Nft {
	return &Nft{r: r, distro: distro, hasSystemctl: hasSystemctl}
}

func (n *Nft) Name() string { return "nft" }

func (n *Nft) ruleset() (NftRuleset, error) {
	out, err := n.r.Query(runner.Cmd{Argv: []string{"nft", "-j", "list", "ruleset"}})
	if err != nil {
		return NftRuleset{}, fmt.Errorf("read the nft ruleset: %v", err)
	}
	return ParseNftJSON(out)
}

func hookOf(d Direction) string {
	if d == Out {
		return "output"
	}
	return "input"
}

func sushChainOf(d Direction) string {
	if d == Out {
		return "sush_out"
	}
	return "sush_in"
}

// nftLoc is where the sush chain for one direction lives or will live.
type nftLoc struct {
	family, table string
	base          string // base chain on the hook
	chain         string // sush_in or sush_out
	own           bool   // sush's own inet sush table
	needChain     bool
	needBase      bool
	needJump      bool
	policy        string
	catchAll      int
	hasCatchAll   bool
}

func (l nftLoc) prefix() string { return l.family + " " + l.table }

func chainList(cs []NftChain) string {
	var parts []string
	for _, c := range cs {
		parts = append(parts, c.Family+" "+c.Table+" "+c.Name)
	}
	return strings.Join(parts, ", ")
}

func locate(rs NftRuleset, d Direction) (nftLoc, error) {
	hook := hookOf(d)
	l := nftLoc{chain: sushChainOf(d)}
	if c, ok := rs.FindChain(l.chain); ok {
		l.family, l.table = c.Family, c.Table
	} else {
		var droppers []NftChain
		for _, c := range rs.ForeignBaseChains(hook) {
			if rs.Drops(c) {
				droppers = append(droppers, c)
			}
		}
		switch len(droppers) {
		case 0:
			l.family, l.table = "inet", "sush"
		case 1:
			l.family, l.table, l.base = droppers[0].Family, droppers[0].Table, droppers[0].Name
		default:
			return l, fmt.Errorf("%d rulesets drop traffic on the %s hook: %s; pick one with --backend",
				len(droppers), hook, chainList(droppers))
		}
	}
	l.own = l.family == "inet" && l.table == "sush"
	if l.own {
		l.base = hook
	} else if l.base == "" {
		for _, c := range rs.Chains {
			if c.Family == l.family && c.Table == l.table && c.Type == "filter" && c.Hook == hook {
				l.base = c.Name
				break
			}
		}
		if l.base == "" {
			return l, fmt.Errorf("table %s holds %s but has no %s base chain", l.prefix(), l.chain, hook)
		}
	}
	l.needChain = !rs.HasChain(l.family, l.table, l.chain)
	l.needBase = !rs.HasChain(l.family, l.table, l.base)
	l.needJump = true
	baseRules := rs.RulesIn(l.family, l.table, l.base)
	for _, r := range baseRules {
		if r.Verdict() == "jump:"+l.chain {
			l.needJump = false
		}
	}
	for _, c := range rs.Chains {
		if c.Family == l.family && c.Table == l.table && c.Name == l.base {
			l.policy = c.Policy
		}
	}
	l.catchAll, l.hasCatchAll = CatchAllHandle(baseRules)
	return l, nil
}

func baseRules(l nftLoc, d Direction) []string {
	iface := "iif lo"
	if d == Out {
		iface = "oif lo"
	}
	icmp := "meta l4proto { icmp, ipv6-icmp }"
	switch l.family {
	case "ip":
		icmp = "meta l4proto icmp"
	case "ip6":
		icmp = "meta l4proto ipv6-icmp"
	}
	p := "add rule " + l.prefix() + " " + l.chain + " "
	return []string{
		p + `ct state established,related accept comment "sush-base"`,
		p + iface + ` accept comment "sush-base"`,
		p + icmp + ` accept comment "sush-base"`,
	}
}

// setup returns the script lines that create whatever is missing.
func setup(l nftLoc, d Direction) []string {
	var lines []string
	if l.own && (l.needChain || l.needBase) {
		lines = append(lines, "add table inet sush")
	}
	if l.needChain {
		lines = append(lines, "add chain "+l.prefix()+" "+l.chain)
		lines = append(lines, baseRules(l, d)...)
	}
	if l.own && l.needBase {
		lines = append(lines, fmt.Sprintf("add chain inet sush %s { type filter hook %s priority 10; policy accept; }", l.base, hookOf(d)))
	}
	if l.needJump {
		if !l.own && l.hasCatchAll {
			lines = append(lines, fmt.Sprintf("insert rule %s %s position %d jump %s", l.prefix(), l.base, l.catchAll, l.chain))
		} else {
			lines = append(lines, fmt.Sprintf("add rule %s %s jump %s", l.prefix(), l.base, l.chain))
		}
	}
	return lines
}

func nftPorts(ps []PortRange) string {
	if len(ps) == 1 {
		return ps[0].String()
	}
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = p.String()
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// nftMatches renders the rule's match expressions and verdict.
func nftMatches(r Rule) string {
	var parts []string
	ipKw := "ip"
	if r.Family() == IPv6 {
		ipKw = "ip6"
	}
	if r.From.IsValid() {
		parts = append(parts, ipKw+" saddr "+prefixString(r.From))
	}
	if r.To.IsValid() {
		parts = append(parts, ipKw+" daddr "+prefixString(r.To))
	}
	l4 := r.L4()
	switch {
	case len(r.Ports) > 0 && len(l4) == 1:
		parts = append(parts, l4[0]+" dport "+nftPorts(r.Ports))
	case len(r.Ports) > 0:
		parts = append(parts, "meta l4proto { tcp, udp } th dport "+nftPorts(r.Ports))
	case len(l4) == 1:
		parts = append(parts, "meta l4proto "+l4[0])
	}
	verdict := map[Action]string{Allow: "accept", Deny: "drop", Reject: "reject"}[r.Action]
	return strings.Join(append(parts, verdict), " ")
}

func tag(r Rule) string { return "sush: " + r.String() }

func script(lines []string) runner.Cmd {
	return runner.Cmd{Argv: []string{"nft", "-f", "-"}, Stdin: strings.Join(lines, "\n") + "\n"}
}

// familyCheck refuses rules a single-family host table cannot see.
func familyCheck(l nftLoc, r Rule) (string, error) {
	only := map[string]Family{"ip": IPv4, "ip6": IPv6}
	f, ok := only[l.family]
	if !ok {
		return "", nil
	}
	name := map[Family]string{IPv4: "IPv4", IPv6: "IPv6"}[f]
	switch r.Family() {
	case f:
		return "", nil
	case AnyFamily:
		return fmt.Sprintf("table %s only sees %s: this rule applies to %s only", l.prefix(), name, name), nil
	}
	return "", fmt.Errorf("table %s only sees %s; this rule is %s", l.prefix(), name, r.Family())
}

func (n *Nft) Add(r Rule, temp bool) (Plan, error) {
	rs, err := n.ruleset()
	if err != nil {
		return Plan{}, err
	}
	l, err := locate(rs, r.Dir)
	if err != nil {
		return Plan{}, err
	}
	var p Plan
	warn, err := familyCheck(l, r)
	if err != nil {
		return p, err
	}
	if warn != "" {
		p.Warnings = append(p.Warnings, warn)
	}
	lines := setup(l, r.Dir)
	lines = append(lines, fmt.Sprintf("add rule %s %s %s comment %q", l.prefix(), l.chain, nftMatches(r), tag(r)))
	p.Cmds = []runner.Cmd{script(lines)}
	return p, nil
}

// sushRules returns the tagged rules of the sush chain for d with their
// location, in chain order.
func sushRules(rs NftRuleset, d Direction) []NftRule {
	var out []NftRule
	for _, c := range rs.Chains {
		if c.Name != sushChainOf(d) || rs.IptablesManaged(c.Family, c.Table) {
			continue
		}
		for _, r := range rs.RulesIn(c.Family, c.Table, c.Name) {
			if strings.HasPrefix(r.Comment, "sush: ") {
				out = append(out, r)
			}
		}
	}
	return out
}

func (n *Nft) Delete(r Rule, temp bool) (Plan, error) {
	rs, err := n.ruleset()
	if err != nil {
		return Plan{}, err
	}
	var p Plan
	for _, nr := range sushRules(rs, r.Dir) {
		if nr.Comment == tag(r) {
			p.Cmds = append(p.Cmds, runner.Cmd{Argv: []string{"nft", "delete", "rule", nr.Family, nr.Table, nr.Chain, "handle", strconv.Itoa(nr.Handle)}})
		}
	}
	if len(p.Cmds) == 0 {
		return p, fmt.Errorf("no sush rule %q", r.String())
	}
	return p, nil
}

func (n *Nft) Rules() (sush, foreign []Rule, err error) {
	rs, err := n.ruleset()
	if err != nil {
		return nil, nil, err
	}
	seen := map[string]bool{}
	for _, d := range []Direction{In, Out} {
		for _, nr := range sushRules(rs, d) {
			r, err := ParseRule(strings.Fields(strings.TrimPrefix(nr.Comment, "sush: ")))
			if err != nil || seen[r.String()] {
				continue
			}
			seen[r.String()] = true
			sush = append(sush, r)
		}
	}
	return sush, nil, nil
}

func (n *Nft) Default(d Direction) (Policy, error) {
	rs, err := n.ruleset()
	if err != nil {
		return PolicyAllow, err
	}
	l, err := locate(rs, d)
	if err != nil {
		return PolicyAllow, err
	}
	if l.policy == "drop" || l.hasCatchAll {
		return PolicyDeny, nil
	}
	return PolicyAllow, nil
}

func (n *Nft) SetDefault(pol Policy, d Direction, temp bool) (Plan, error) {
	rs, err := n.ruleset()
	if err != nil {
		return Plan{}, err
	}
	l, err := locate(rs, d)
	if err != nil {
		return Plan{}, err
	}
	var p Plan
	word := "accept"
	if pol == PolicyDeny {
		word = "drop"
	} else if l.hasCatchAll {
		p.Warnings = append(p.Warnings, fmt.Sprintf(
			"chain %s %s ends with a catch-all reject (handle %d), so it still rejects what no rule allows",
			l.prefix(), l.base, l.catchAll))
	}
	lines := setup(l, d)
	lines = append(lines, fmt.Sprintf("chain %s %s { policy %s; }", l.prefix(), l.base, word))
	p.Cmds = []runner.Cmd{script(lines)}
	return p, nil
}

const (
	nftSnapshot = "/etc/sush/sush.nft"
	nftInclude  = `include "/etc/sush/sush.nft"`
)

// nftConfPath is the file the distro's nftables service loads at boot.
func nftConfPath(f detect.Family) (string, bool) {
	switch f {
	case detect.Arch, detect.Debian:
		return "/etc/nftables.conf", true
	case detect.RHEL:
		return "/etc/sysconfig/nftables.conf", true
	}
	return "", false
}

// Persist snapshots every table sush touched into /etc/sush/sush.nft and
// makes sure the distro's nftables config includes it once (no backup: the
// only change to that file is one appended include line).
func (n *Nft) Persist() (Plan, error) {
	conf, ok := nftConfPath(n.distro)
	if !ok {
		return Plan{Warnings: []string{"unknown distro: rules are active now but will not survive a reboot"}}, nil
	}
	rs, err := n.ruleset()
	if err != nil {
		return Plan{}, err
	}
	var tables []string
	seen := map[string]bool{}
	for _, c := range rs.Chains {
		key := c.Family + " " + c.Table
		if seen[key] || rs.IptablesManaged(c.Family, c.Table) {
			continue
		}
		if key == "inet sush" || c.Name == "sush_in" || c.Name == "sush_out" {
			seen[key] = true
			tables = append(tables, key)
		}
	}
	var snap strings.Builder
	snap.WriteString("#!/usr/sbin/nft -f\n# Managed by sush. Regenerated after every change made with firewall.\n")
	for _, t := range tables {
		out, err := n.r.Query(runner.Cmd{Argv: append([]string{"nft", "-s", "list", "table"}, strings.Fields(t)...)})
		if err != nil {
			return Plan{}, fmt.Errorf("snapshot table %s: %v", t, err)
		}
		fmt.Fprintf(&snap, "table %s\ndelete table %s\n%s", t, t, out)
	}
	p := Plan{Cmds: []runner.Cmd{
		{Argv: []string{"mkdir", "-p", "/etc/sush"}},
		{Argv: []string{"tee", nftSnapshot}, Stdin: snap.String()},
	}}
	// A missing config file reads as empty: tee -a creates it.
	cur, _ := n.r.Query(runner.Cmd{Argv: []string{"cat", conf}})
	if !strings.Contains(cur, nftInclude) {
		p.Cmds = append(p.Cmds, runner.Cmd{Argv: []string{"tee", "-a", conf}, Stdin: "\n# added by sush\n" + nftInclude + "\n"})
	}
	if n.hasSystemctl {
		state, _ := n.r.Query(runner.Cmd{Argv: []string{"systemctl", "is-enabled", "nftables"}})
		if strings.TrimSpace(state) != "enabled" {
			p.Cmds = append(p.Cmds, runner.Cmd{Argv: []string{"systemctl", "enable", "nftables"}, Optional: true})
		}
	}
	return p, nil
}

func (n *Nft) List() (string, error) {
	return n.r.Query(runner.Cmd{Argv: []string{"nft", "list", "ruleset"}})
}
