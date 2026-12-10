package firewall

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/NeoDino7/sush/internal/runner"
)

// UFW writes sush rules as ufw rules tagged with `comment 'sush: ...'`.
// ufw appends, which gives first-added-wins and existing-rules-first.
type UFW struct {
	r      runner.Runner
	active bool
}

// NewUFW returns the ufw backend; active is whether ufw is enabled.
func NewUFW(r runner.Runner, active bool) *UFW { return &UFW{r: r, active: active} }

func (u *UFW) Name() string { return "ufw" }

var errUFWTemp = errors.New("ufw has no runtime-only rules; drop --temp")

// ufwParts splits a rule the way ufw needs it: a port list or range without
// a protocol becomes a tcp and a udp rule.
func ufwParts(r Rule) []Rule {
	multi := len(r.Ports) > 1 || (len(r.Ports) == 1 && r.Ports[0].Lo != r.Ports[0].Hi)
	if r.Proto != AnyProto || !multi {
		return []Rule{r}
	}
	tcp, udp := r, r
	tcp.Proto, udp.Proto = TCP, UDP
	return []Rule{tcp, udp}
}

func addrOrAny(p Rule, from bool) string {
	pre := p.To
	if from {
		pre = p.From
	}
	if !pre.IsValid() {
		return "any"
	}
	return prefixString(pre)
}

// ufwArgv renders one part without the comment.
func ufwArgv(p Rule) []string {
	argv := []string{"ufw", p.Action.String(), p.Dir.String()}
	if p.Proto != AnyProto {
		argv = append(argv, "proto", p.Proto.String())
	}
	argv = append(argv, "from", addrOrAny(p, true), "to", addrOrAny(p, false))
	if len(p.Ports) > 0 {
		argv = append(argv, "port", strings.ReplaceAll(p.PortsString(), "-", ":"))
	}
	return argv
}

func (u *UFW) Add(r Rule, temp bool) (Plan, error) {
	if temp {
		return Plan{}, errUFWTemp
	}
	sush, foreign, err := u.Rules()
	if err != nil {
		return Plan{}, err
	}
	var p Plan
	for _, part := range ufwParts(r) {
		// ufw treats a rule equal to an existing one as an update and
		// rewrites its comment, which would take that rule over.
		for _, f := range foreign {
			if f.String() == part.String() {
				return Plan{}, fmt.Errorf("ufw already has %q (not managed by sush); adding this would take it over", f.String())
			}
		}
		for _, s := range sush {
			if s.String() == part.String() && s.String() != r.String() {
				return Plan{}, fmt.Errorf("ufw already has sush rule %q, which this rule would take over; delete it first", s.String())
			}
		}
		p.Cmds = append(p.Cmds, runner.Cmd{Argv: append(ufwArgv(part), "comment", tagFor(r, false))})
	}
	if !u.active {
		p.Warnings = append(p.Warnings, "ufw is inactive: the rule is saved but not enforced until ufw is enabled (firewall default deny in enables it)")
	}
	return p, nil
}

func (u *UFW) Delete(r Rule, temp bool) (Plan, error) {
	if temp {
		return Plan{}, errUFWTemp
	}
	sush, _, err := u.Rules()
	if err != nil {
		return Plan{}, err
	}
	found := false
	for _, s := range sush {
		found = found || s.String() == r.String()
	}
	if !found {
		return Plan{}, fmt.Errorf("no sush rule %q", r.String())
	}
	var p Plan
	for _, part := range ufwParts(r) {
		argv := ufwArgv(part)
		p.Cmds = append(p.Cmds, runner.Cmd{Argv: append([]string{"ufw", "delete"}, argv[1:]...)})
	}
	return p, nil
}

func portLike(s string) bool {
	return s != "" && strings.Trim(s, "0123456789,:") == ""
}

// ufwToWords turns a foreign `ufw show added` line into sush words. Rules
// sush cannot express (interfaces, limit, route, logging, apps, source
// ports) are rejected.
func ufwToWords(line string) ([]string, bool) {
	s, ok := strings.CutPrefix(strings.TrimSpace(line), "ufw ")
	if !ok {
		return nil, false
	}
	if i := strings.Index(s, " comment '"); i >= 0 {
		s = s[:i]
	}
	w := strings.Fields(s)
	if len(w) == 0 {
		return nil, false
	}
	switch w[0] {
	case "allow", "deny", "reject":
	default:
		return nil, false
	}
	out := []string{w[0]}
	rest := w[1:]
	dir := "in"
	if len(rest) > 0 && (rest[0] == "in" || rest[0] == "out") {
		dir, rest = rest[0], rest[1:]
	}
	out = append(out, dir)
	if len(rest) == 1 {
		port, proto, _ := strings.Cut(rest[0], "/")
		if !portLike(port) {
			return nil, false
		}
		out = append(out, "port", port)
		if proto != "" {
			out = append(out, "proto", proto)
		}
		return out, true
	}
	last := ""
	for i := 0; i < len(rest); i += 2 {
		if i+1 >= len(rest) {
			return nil, false
		}
		switch k := rest[i]; k {
		case "from", "to":
			last = k
		case "port":
			if last != "to" {
				return nil, false // a port after from is a source port
			}
		case "proto":
		default:
			return nil, false
		}
		out = append(out, rest[i], rest[i+1])
	}
	return out, true
}

func (u *UFW) Rules() (sush, foreign []Rule, err error) {
	out, err := u.r.Query(runner.Cmd{Argv: []string{"ufw", "show", "added"}})
	if err != nil {
		return nil, nil, fmt.Errorf("ufw show added: %v", err)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "ufw ") {
			continue
		}
		if i := strings.Index(line, "comment 'sush: "); i >= 0 {
			text := strings.TrimSuffix(line[i+len("comment 'sush: "):], "'")
			r, err := ParseRule(strings.Fields(text))
			if err == nil && !seen[r.String()] {
				seen[r.String()] = true
				sush = append(sush, r)
			}
			continue
		}
		if words, ok := ufwToWords(line); ok {
			if r, err := ParseRule(words); err == nil {
				foreign = append(foreign, r)
			}
		}
	}
	return sush, foreign, nil
}

var ufwDefaultRe = regexp.MustCompile(`Default: (\w+) \(incoming\), (\w+) \(outgoing\)`)

func (u *UFW) Default(d Direction) (Policy, error) {
	if !u.active {
		return PolicyAllow, nil
	}
	out, err := u.r.Query(runner.Cmd{Argv: []string{"ufw", "status", "verbose"}})
	if err != nil {
		return PolicyAllow, fmt.Errorf("ufw status verbose: %v", err)
	}
	m := ufwDefaultRe.FindStringSubmatch(out)
	if m == nil {
		return PolicyAllow, errors.New("ufw status verbose shows no default policy")
	}
	v := m[1]
	if d == Out {
		v = m[2]
	}
	if v == "deny" || v == "reject" {
		return PolicyDeny, nil
	}
	return PolicyAllow, nil
}

func (u *UFW) SetDefault(pol Policy, d Direction, temp bool) (Plan, error) {
	if temp {
		return Plan{}, errUFWTemp
	}
	dir := "incoming"
	if d == Out {
		dir = "outgoing"
	}
	p := Plan{Cmds: []runner.Cmd{{Argv: []string{"ufw", "default", pol.String(), dir}}}}
	if pol == PolicyDeny && !u.active {
		p.Cmds = append(p.Cmds, runner.Cmd{Argv: []string{"ufw", "--force", "enable"}})
	}
	return p, nil
}

// Persist is empty: ufw saves every change itself.
func (u *UFW) Persist() (Plan, error) { return Plan{}, nil }

func (u *UFW) List() (string, error) {
	return u.r.Query(runner.Cmd{Argv: []string{"ufw", "status", "numbered"}})
}

// Promote is never needed: ufw refuses --temp.
func (u *UFW) Promote(r Rule) (Plan, error) { return Plan{}, errUFWTemp }
