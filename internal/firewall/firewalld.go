package firewall

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/NeoDino7/sush/internal/runner"
)

// Firewalld writes sush rules as rich rules with priorities 1000..32000 in
// the default zone (inbound) or in the sush-out policy (outbound). Positive
// priorities run after the zone's own rules, services and ports, so
// existing rules come first; ascending priorities make the first added win.
type Firewalld struct {
	r       runner.Runner
	version string
}

const (
	richMin    = 1000
	richMax    = 32000
	sushPolicy = "sush-out"
	reloadNote = "firewalld reload drops rules added with --temp"
)

// NewFirewalld returns the firewalld backend; version is firewall-cmd --version.
func NewFirewalld(r runner.Runner, version string) *Firewalld {
	return &Firewalld{r: r, version: strings.TrimSpace(version)}
}

func (f *Firewalld) Name() string { return "firewalld" }

func (f *Firewalld) q(argv ...string) (string, error) {
	return f.r.Query(runner.Cmd{Argv: append([]string{"firewall-cmd"}, argv...)})
}

func fwCmd(perm bool, tgt []string, args ...string) runner.Cmd {
	argv := []string{"firewall-cmd"}
	if perm {
		argv = append(argv, "--permanent")
	}
	argv = append(append(argv, tgt...), args...)
	return runner.Cmd{Argv: argv}
}

func versionAtLeast(v string, major, minor int) bool {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return false
	}
	ma, err1 := strconv.Atoi(parts[0])
	mi, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return ma > major || (ma == major && mi >= minor)
}

// target returns the firewall-cmd arguments selecting the zone or policy.
func (f *Firewalld) target(d Direction) ([]string, error) {
	if d == Out {
		if !versionAtLeast(f.version, 0, 9) {
			return nil, fmt.Errorf("outbound rules need firewalld 0.9 or newer (found %s)", f.version)
		}
		return []string{"--policy", sushPolicy}, nil
	}
	z, err := f.q("--get-default-zone")
	if err != nil {
		return nil, fmt.Errorf("firewall-cmd --get-default-zone: %v", err)
	}
	return []string{"--zone", strings.TrimSpace(z)}, nil
}

func (f *Firewalld) policyExists() bool {
	out, err := f.q("--permanent", "--get-policies")
	if err != nil {
		return false
	}
	for _, p := range strings.Fields(out) {
		if p == sushPolicy {
			return true
		}
	}
	return false
}

func policySetup(reload bool) []runner.Cmd {
	cmds := []runner.Cmd{
		{Argv: []string{"firewall-cmd", "--permanent", "--new-policy", sushPolicy}},
		{Argv: []string{"firewall-cmd", "--permanent", "--policy", sushPolicy, "--add-ingress-zone", "HOST"}},
		{Argv: []string{"firewall-cmd", "--permanent", "--policy", sushPolicy, "--add-egress-zone", "ANY"}},
	}
	if reload {
		cmds = append(cmds, runner.Cmd{Argv: []string{"firewall-cmd", "--reload"}})
	}
	return cmds
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func (f *Firewalld) list(tgt []string, perm bool) []string {
	args := append([]string{}, tgt...)
	if perm {
		args = append([]string{"--permanent"}, args...)
	}
	out, err := f.q(append(args, "--list-rich-rules")...)
	if err != nil {
		return nil
	}
	return nonEmptyLines(out)
}

// renderRich renders one rich rule per (protocol, port entry), priority
// first as firewalld itself prints it.
func renderRich(r Rule, prio int) []string {
	head := fmt.Sprintf(`rule priority="%d"`, prio)
	if f := r.Family(); f != AnyFamily {
		head += fmt.Sprintf(` family="%s"`, f)
	}
	if r.From.IsValid() {
		head += fmt.Sprintf(` source address="%s"`, prefixString(r.From))
	}
	if r.To.IsValid() {
		head += fmt.Sprintf(` destination address="%s"`, prefixString(r.To))
	}
	action := " " + map[Action]string{Allow: "accept", Deny: "drop", Reject: "reject"}[r.Action]
	l4 := r.L4()
	switch {
	case len(r.Ports) > 0:
		var out []string
		for _, p := range l4 {
			for _, pr := range r.Ports {
				out = append(out, fmt.Sprintf(`%s port port="%s" protocol="%s"%s`, head, pr, p, action))
			}
		}
		return out
	case len(l4) == 1:
		return []string{fmt.Sprintf(`%s protocol value="%s"%s`, head, l4[0], action)}
	}
	return []string{head + action}
}

var (
	richPrioRe   = regexp.MustCompile(` priority="(-?\d+)"`)
	richFamilyRe = regexp.MustCompile(` family="(ipv4|ipv6)"`)
	richSrcRe    = regexp.MustCompile(` source address="([^"]+)"`)
	richDstRe    = regexp.MustCompile(` destination address="([^"]+)"`)
	richPortRe   = regexp.MustCompile(` port port="([0-9-]+)" protocol="(tcp|udp)"`)
	richProtoRe  = regexp.MustCompile(` protocol value="(tcp|udp)"`)
	richActionRe = regexp.MustCompile(` (accept|drop|reject)( type="[^"]*")?$`)
)

// parseRich reads one rich rule that sush can express; anything with
// other elements (services, logging, NOT, source ports...) is rejected.
// A missing priority is 0. The rule's direction is In.
func parseRich(s string) (Rule, int, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), "rule")
	if !ok {
		return Rule{}, 0, false
	}
	take := func(re *regexp.Regexp) []string {
		m := re.FindStringSubmatch(rest)
		if m != nil {
			rest = strings.Replace(rest, m[0], "", 1)
		}
		return m
	}
	var r Rule
	prio := 0
	if m := take(richPrioRe); m != nil {
		prio, _ = strconv.Atoi(m[1])
	}
	take(richFamilyRe)
	m := take(richActionRe)
	if m == nil {
		return Rule{}, 0, false
	}
	r.Action = map[string]Action{"accept": Allow, "drop": Deny, "reject": Reject}[m[1]]
	var err error
	if m := take(richSrcRe); m != nil {
		if r.From, err = parseAddr(m[1]); err != nil {
			return Rule{}, 0, false
		}
	}
	if m := take(richDstRe); m != nil {
		if r.To, err = parseAddr(m[1]); err != nil {
			return Rule{}, 0, false
		}
	}
	if m := take(richPortRe); m != nil {
		if r.Ports, err = parsePorts(m[1]); err != nil {
			return Rule{}, 0, false
		}
		r.Proto = map[string]Proto{"tcp": TCP, "udp": UDP}[m[2]]
	} else if m := take(richProtoRe); m != nil {
		r.Proto = map[string]Proto{"tcp": TCP, "udp": UDP}[m[1]]
	}
	if strings.TrimSpace(rest) != "" {
		return Rule{}, 0, false
	}
	return r, prio, true
}

type richGroup struct {
	prio int
	rule Rule
	strs []string
}

// richGroups merges the sush-range rich rules of a listing into sush rules,
// ordered by priority (runtime listings come in arbitrary order).
func richGroups(list []string, dir Direction) []richGroup {
	byPrio := map[int]*richGroup{}
	protos := map[int]map[Proto]bool{}
	var prios []int
	for _, s := range list {
		r, prio, ok := parseRich(s)
		if !ok || prio < richMin || prio > richMax {
			continue
		}
		g, seen := byPrio[prio]
		if !seen {
			r.Dir = dir
			g = &richGroup{prio: prio, rule: r}
			g.rule.Ports = nil
			byPrio[prio] = g
			protos[prio] = map[Proto]bool{}
			prios = append(prios, prio)
		}
		g.strs = append(g.strs, s)
		protos[prio][r.Proto] = true
		g.rule.Ports = append(g.rule.Ports, r.Ports...)
	}
	sort.Ints(prios)
	var out []richGroup
	for _, p := range prios {
		g := byPrio[p]
		if len(g.rule.Ports) > 0 {
			g.rule.Ports = mergeEqual(g.rule.Ports)
			if protos[p][TCP] && protos[p][UDP] {
				g.rule.Proto = AnyProto
			}
		}
		out = append(out, *g)
	}
	return out
}

// mergeEqual sorts port entries and drops exact duplicates (the canonical
// form ParseRule produces).
func mergeEqual(ps []PortRange) []PortRange {
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].Lo != ps[j].Lo {
			return ps[i].Lo < ps[j].Lo
		}
		return ps[i].Hi < ps[j].Hi
	})
	var out []PortRange
	for _, p := range ps {
		if n := len(out); n > 0 && out[n-1] == p {
			continue
		}
		out = append(out, p)
	}
	return out
}

// groupRich returns the sush rules held in a rich rule listing.
func groupRich(list []string, dir Direction) []Rule {
	var out []Rule
	for _, g := range richGroups(list, dir) {
		out = append(out, g.rule)
	}
	return out
}

// nextPriority is one above the highest sush-range priority, or 1000.
func nextPriority(list string) int {
	next := richMin
	for _, m := range richPrioRe.FindAllStringSubmatch(list, -1) {
		p, _ := strconv.Atoi(m[1])
		if p >= richMin && p <= richMax && p+1 > next {
			next = p + 1
		}
	}
	return next
}

func (f *Firewalld) Add(r Rule, temp bool) (Plan, error) {
	tgt, err := f.target(r.Dir)
	if err != nil {
		return Plan{}, err
	}
	p := Plan{Warnings: f.zoneWarnings(tgt)}
	if r.Dir == Out && !f.policyExists() {
		p.Cmds = append(p.Cmds, policySetup(true)...)
		p.Warnings = append(p.Warnings, reloadNote)
	}
	all := append(f.list(tgt, false), f.list(tgt, true)...)
	prio := nextPriority(strings.Join(all, "\n"))
	if prio > richMax {
		return Plan{}, fmt.Errorf("sush's firewalld priority range (%d-%d) is full", richMin, richMax)
	}
	strs := renderRich(r, prio)
	for _, s := range strs {
		p.Cmds = append(p.Cmds, fwCmd(false, tgt, "--add-rich-rule", s))
	}
	if !temp {
		for _, s := range strs {
			p.Cmds = append(p.Cmds, fwCmd(true, tgt, "--add-rich-rule", s))
		}
	}
	return p, nil
}

func (f *Firewalld) Delete(r Rule, temp bool) (Plan, error) {
	tgt, err := f.target(r.Dir)
	if err != nil {
		return Plan{}, err
	}
	var p Plan
	if r.Dir == Out && !f.policyExists() {
		return p, fmt.Errorf("no sush rule %q", r.String())
	}
	perms := []bool{false}
	if !temp {
		perms = append(perms, true)
	}
	for _, perm := range perms {
		for _, g := range richGroups(f.list(tgt, perm), r.Dir) {
			if g.rule.String() != r.String() {
				continue
			}
			for _, s := range g.strs {
				p.Cmds = append(p.Cmds, fwCmd(perm, tgt, "--remove-rich-rule", s))
			}
		}
	}
	if len(p.Cmds) == 0 {
		return p, fmt.Errorf("no sush rule %q", r.String())
	}
	return p, nil
}

// zoneAllows turns zone ports and services into allow rules. Services that
// limit the destination are skipped.
func (f *Firewalld) zoneAllows(tgt []string) []Rule {
	var out []Rule
	add := func(entry string) {
		port, proto, ok := strings.Cut(entry, "/")
		if !ok {
			return
		}
		if r, err := ParseRule([]string{"allow", "in", "port", port, "proto", proto}); err == nil {
			out = append(out, r)
		}
	}
	if ports, err := f.q(append(append([]string{}, tgt...), "--list-ports")...); err == nil {
		for _, e := range strings.Fields(ports) {
			add(e)
		}
	}
	services, err := f.q(append(append([]string{}, tgt...), "--list-services")...)
	if err != nil {
		return out
	}
	for _, svc := range strings.Fields(services) {
		info, err := f.q("--info-service", svc)
		if err != nil {
			continue
		}
		var ports []string
		restricted := false
		for _, l := range strings.Split(info, "\n") {
			k, v, _ := strings.Cut(strings.TrimSpace(l), ":")
			switch k {
			case "ports":
				ports = strings.Fields(v)
			case "destination":
				restricted = strings.TrimSpace(v) != ""
			}
		}
		if !restricted {
			for _, e := range ports {
				add(e)
			}
		}
	}
	return out
}

func (f *Firewalld) Rules() (sush, foreign []Rule, err error) {
	tgt, err := f.target(In)
	if err != nil {
		return nil, nil, err
	}
	runtime := f.list(tgt, false)
	sush = f.withTemp(tgt, runtime, In)
	type pr struct {
		prio int
		r    Rule
	}
	var low []pr
	for _, s := range runtime {
		if r, prio, ok := parseRich(s); ok && prio < richMin {
			low = append(low, pr{prio, r})
		}
	}
	sort.SliceStable(low, func(i, j int) bool { return low[i].prio < low[j].prio })
	for _, x := range low {
		foreign = append(foreign, x.r)
	}
	foreign = append(foreign, f.zoneAllows(tgt)...)
	if versionAtLeast(f.version, 0, 9) && f.policyExists() {
		pol := []string{"--policy", sushPolicy}
		sush = append(sush, f.withTemp(pol, f.list(pol, false), Out)...)
	}
	return sush, foreign, nil
}

func (f *Firewalld) Default(d Direction) (Policy, error) {
	if d == Out {
		if !versionAtLeast(f.version, 0, 9) || !f.policyExists() {
			return PolicyAllow, nil
		}
		t, err := f.q("--permanent", "--policy", sushPolicy, "--get-target")
		if err != nil {
			return PolicyAllow, err
		}
		if t = strings.TrimSpace(t); t == "CONTINUE" || t == "ACCEPT" {
			return PolicyAllow, nil
		}
		return PolicyDeny, nil
	}
	tgt, err := f.target(In)
	if err != nil {
		return PolicyAllow, err
	}
	t, err := f.q(append(append([]string{"--permanent"}, tgt...), "--get-target")...)
	if err != nil {
		return PolicyAllow, err
	}
	if strings.TrimSpace(t) == "ACCEPT" {
		return PolicyAllow, nil
	}
	return PolicyDeny, nil
}

func (f *Firewalld) SetDefault(pol Policy, d Direction, temp bool) (Plan, error) {
	if temp {
		return Plan{}, errors.New("firewalld changes the default policy only permanently; drop --temp")
	}
	tgt, err := f.target(d)
	if err != nil {
		return Plan{}, err
	}
	var p Plan
	target := map[Policy]string{PolicyDeny: "DROP", PolicyAllow: "ACCEPT"}[pol]
	if d == Out {
		if !f.policyExists() {
			p.Cmds = append(p.Cmds, policySetup(false)...)
		}
		if pol == PolicyAllow {
			target = "CONTINUE"
		}
	}
	p.Cmds = append(p.Cmds, fwCmd(true, tgt, "--set-target", target), runner.Cmd{Argv: []string{"firewall-cmd", "--reload"}})
	p.Warnings = append(p.Warnings, reloadNote)
	p.Warnings = append(p.Warnings, f.zoneWarnings(tgt)...)
	return p, nil
}

// Persist is empty: every change is also made with --permanent.
func (f *Firewalld) Persist() (Plan, error) { return Plan{}, nil }

func (f *Firewalld) List() (string, error) {
	out, err := f.q("--list-all")
	if err != nil {
		return out, err
	}
	if versionAtLeast(f.version, 0, 9) && f.policyExists() {
		pol, err := f.q("--policy", sushPolicy, "--list-all")
		if err != nil {
			return out, err
		}
		out += "\n" + pol
	}
	return out, nil
}

// withTemp groups a runtime listing into sush rules, marking Temp the ones
// whose rich rules are not all in the permanent configuration (added with
// --temp, or a permanent add that failed halfway).
func (f *Firewalld) withTemp(tgt, runtime []string, dir Direction) []Rule {
	perm := map[string]bool{}
	for _, s := range f.list(tgt, true) {
		perm[s] = true
	}
	var out []Rule
	for _, g := range richGroups(runtime, dir) {
		for _, s := range g.strs {
			if !perm[s] {
				g.rule.Temp = true
			}
		}
		out = append(out, g.rule)
	}
	return out
}

// Promote adds the rich rules of r that exist only at runtime to the
// permanent configuration, with the same priority.
func (f *Firewalld) Promote(r Rule) (Plan, error) {
	tgt, err := f.target(r.Dir)
	if err != nil {
		return Plan{}, err
	}
	perm := map[string]bool{}
	for _, s := range f.list(tgt, true) {
		perm[s] = true
	}
	var p Plan
	for _, g := range richGroups(f.list(tgt, false), r.Dir) {
		if g.rule.String() != r.String() {
			continue
		}
		for _, s := range g.strs {
			if !perm[s] {
				p.Cmds = append(p.Cmds, fwCmd(true, tgt, "--add-rich-rule", s))
			}
		}
	}
	if len(p.Cmds) == 0 {
		return p, fmt.Errorf("no runtime-only sush rule %q", r.String())
	}
	return p, nil
}

// zoneWarnings warns, for a zone target, when other zones are active:
// traffic firewalld puts there (by interface or source) never sees rules
// added to the default zone.
func (f *Firewalld) zoneWarnings(tgt []string) []string {
	if len(tgt) != 2 || tgt[0] != "--zone" {
		return nil
	}
	out, err := f.q("--get-active-zones")
	if err != nil {
		return nil
	}
	def := tgt[1]
	var others []string
	zone, binds := "", []string(nil)
	flush := func() {
		if zone == "" || zone == def {
			return
		}
		s := zone
		if len(binds) > 0 {
			s += " (" + strings.Join(binds, "; ") + ")"
		}
		others = append(others, s)
	}
	for _, l := range strings.Split(out, "\n") {
		switch {
		case strings.TrimSpace(l) == "":
		case l[0] != ' ' && l[0] != '\t':
			flush()
			// The first word: firewalld 2 appends "(default)".
			zone, binds = strings.Fields(l)[0], nil
		default:
			binds = append(binds, strings.TrimSpace(l))
		}
	}
	flush()
	if len(others) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("zones besides the default zone %s are active: %s; sush rules apply only to traffic in %s",
		def, strings.Join(others, ", "), def)}
}
