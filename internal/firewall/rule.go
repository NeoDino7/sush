// Package firewall holds the sush rule language and its translation into
// ufw, firewalld, nft and iptables commands.
package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Action is what happens to a matching packet.
type Action int

const (
	Allow Action = iota
	Deny
	Reject
)

func (a Action) String() string {
	switch a {
	case Deny:
		return "deny"
	case Reject:
		return "reject"
	}
	return "allow"
}

// Direction is the traffic direction a rule applies to.
type Direction int

const (
	In Direction = iota
	Out
)

func (d Direction) String() string {
	if d == Out {
		return "out"
	}
	return "in"
}

// Proto is the layer 4 protocol a rule is limited to.
type Proto int

const (
	AnyProto Proto = iota
	TCP
	UDP
)

func (p Proto) String() string {
	switch p {
	case TCP:
		return "tcp"
	case UDP:
		return "udp"
	}
	return "any"
}

// Family is the IP family a rule applies to.
type Family int

const (
	AnyFamily Family = iota
	IPv4
	IPv6
)

func (f Family) String() string {
	switch f {
	case IPv4:
		return "ipv4"
	case IPv6:
		return "ipv6"
	}
	return "any"
}

// PortRange is an inclusive port range; a single port has Lo == Hi.
type PortRange struct{ Lo, Hi uint16 }

func (p PortRange) String() string {
	if p.Lo == p.Hi {
		return strconv.Itoa(int(p.Lo))
	}
	return fmt.Sprintf("%d-%d", p.Lo, p.Hi)
}

// MaxPortEntries is the most port entries a rule may hold, a range counting
// as two. It is the limit of iptables multiport and of ufw port lists.
const MaxPortEntries = 15

// Rule is one parsed sush firewall rule. A zero (invalid) prefix means any.
type Rule struct {
	Action   Action
	Dir      Direction
	From, To netip.Prefix
	Ports    []PortRange
	Proto    Proto
	// Temp marks a rule read back from a backend that was added with
	// --temp. It is not part of the canonical form.
	Temp bool
}

// ParseRule parses `<action> [in|out] [from ADDR] [to ADDR] [port PORTS]
// [proto tcp|udp|any]`; keywords may come in any order, each at most once.
func ParseRule(words []string) (Rule, error) {
	var r Rule
	if len(words) == 0 {
		return r, errors.New("missing action: use allow, deny or reject")
	}
	switch words[0] {
	case "allow":
		r.Action = Allow
	case "deny":
		r.Action = Deny
	case "reject":
		r.Action = Reject
	default:
		return r, fmt.Errorf("unknown action %q: use allow, deny or reject", words[0])
	}
	seen := map[string]bool{}
	once := func(k string) error {
		if seen[k] {
			return fmt.Errorf("%s given twice", k)
		}
		seen[k] = true
		return nil
	}
	for i := 1; i < len(words); i++ {
		w := words[i]
		switch w {
		case "in", "input", "incoming", "out", "output", "outgoing":
			if err := once("direction"); err != nil {
				return r, err
			}
			if w == "out" || w == "output" || w == "outgoing" {
				r.Dir = Out
			}
			continue
		case "on":
			return r, errors.New("interface matching (on IFACE) is not supported yet")
		case "from", "to", "port", "proto":
		default:
			return r, fmt.Errorf("unexpected %q: expected in, out, from, to, port or proto", w)
		}
		if err := once(w); err != nil {
			return r, err
		}
		if i+1 >= len(words) {
			return r, fmt.Errorf("missing value after %s", w)
		}
		i++
		v := words[i]
		var err error
		switch w {
		case "from":
			r.From, err = parseAddr(v)
		case "to":
			r.To, err = parseAddr(v)
		case "port":
			r.Ports, err = parsePorts(v)
		case "proto":
			switch v {
			case "tcp":
				r.Proto = TCP
			case "udp":
				r.Proto = UDP
			case "any":
				r.Proto = AnyProto
			default:
				err = fmt.Errorf("unknown protocol %q: use tcp, udp or any", v)
			}
		}
		if err != nil {
			return r, err
		}
	}
	if r.From.IsValid() && r.To.IsValid() && r.From.Addr().Is4() != r.To.Addr().Is4() {
		return r, errors.New("from and to must be the same IP family")
	}
	return r, nil
}

func parseAddr(s string) (netip.Prefix, error) {
	if s == "any" {
		return netip.Prefix{}, nil
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return p, fmt.Errorf("bad address %q: %v", s, err)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("bad address %q: expected an IP, a CIDR or any", s)
	}
	if a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("bad address %q: zones are not supported", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func parsePort(s string) (uint16, error) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("port %q is not a number", s)
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %d is outside 1-65535", n)
	}
	return uint16(n), nil
}

func parsePorts(s string) ([]PortRange, error) {
	var out []PortRange
	for _, part := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		if !isRange {
			lo, hi, isRange = strings.Cut(part, ":")
		}
		a, err := parsePort(lo)
		if err != nil {
			return nil, err
		}
		b := a
		if isRange {
			if b, err = parsePort(hi); err != nil {
				return nil, err
			}
			if a > b {
				return nil, fmt.Errorf("bad port range %q: start is above end", part)
			}
		}
		out = append(out, PortRange{a, b})
	}
	// Canonical order: sorted, exact duplicates dropped, so every backend
	// (and firewalld's unordered listings) agrees on one form.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Lo != out[j].Lo {
			return out[i].Lo < out[j].Lo
		}
		return out[i].Hi < out[j].Hi
	})
	entries := 0
	uniq := out[:0]
	for _, p := range out {
		if n := len(uniq); n > 0 && p == uniq[n-1] {
			continue
		}
		uniq = append(uniq, p)
		if p.Lo == p.Hi {
			entries++
		} else {
			entries += 2
		}
	}
	out = uniq
	if entries > MaxPortEntries {
		return nil, fmt.Errorf("too many ports: at most %d entries, a range counts as 2", MaxPortEntries)
	}
	return out, nil
}

func prefixString(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// PortsString joins the port entries with commas, ranges as a-b.
func (r Rule) PortsString() string {
	parts := make([]string, len(r.Ports))
	for i, p := range r.Ports {
		parts[i] = p.String()
	}
	return strings.Join(parts, ",")
}

// String is the canonical form, used for display, tags and delete matching.
func (r Rule) String() string {
	var b strings.Builder
	b.WriteString(r.Action.String() + " " + r.Dir.String())
	if r.From.IsValid() {
		b.WriteString(" from " + prefixString(r.From))
	}
	if r.To.IsValid() {
		b.WriteString(" to " + prefixString(r.To))
	}
	if len(r.Ports) > 0 {
		b.WriteString(" port " + r.PortsString())
	}
	if r.Proto != AnyProto {
		b.WriteString(" proto " + r.Proto.String())
	}
	return b.String()
}

// Family is the IP family implied by the addresses; AnyFamily without any.
func (r Rule) Family() Family {
	for _, p := range []netip.Prefix{r.From, r.To} {
		if p.IsValid() {
			if p.Addr().Is4() {
				return IPv4
			}
			return IPv6
		}
	}
	return AnyFamily
}

// L4 lists the layer 4 protocols the rule needs: a port without a protocol
// means tcp and udp; no port and no protocol means nil (all traffic).
func (r Rule) L4() []string {
	switch r.Proto {
	case TCP:
		return []string{"tcp"}
	case UDP:
		return []string{"udp"}
	}
	if len(r.Ports) > 0 {
		return []string{"tcp", "udp"}
	}
	return nil
}

// Covers reports whether r matches every packet o matches (same direction;
// the action is ignored).
func (r Rule) Covers(o Rule) bool {
	if r.Dir != o.Dir {
		return false
	}
	if !prefixCovers(r.From, o.From) || !prefixCovers(r.To, o.To) {
		return false
	}
	// Address-less rules match both families; a rule with addresses only one.
	if rf, of := r.Family(), o.Family(); rf != AnyFamily && rf != of {
		return false
	}
	rl4, ol4 := r.L4(), o.L4()
	if rl4 != nil {
		if ol4 == nil {
			return false
		}
		for _, p := range ol4 {
			if !contains(rl4, p) {
				return false
			}
		}
	}
	if len(r.Ports) > 0 {
		if len(o.Ports) == 0 {
			return false
		}
		merged := mergeRanges(r.Ports)
		for _, p := range o.Ports {
			if !rangeIn(p, merged) {
				return false
			}
		}
	}
	return true
}

func prefixCovers(r, o netip.Prefix) bool {
	if !r.IsValid() {
		return true
	}
	if !o.IsValid() {
		return false
	}
	return r.Addr().Is4() == o.Addr().Is4() && r.Bits() <= o.Bits() && r.Contains(o.Addr())
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func mergeRanges(in []PortRange) []PortRange {
	rs := append([]PortRange(nil), in...)
	sort.Slice(rs, func(i, j int) bool { return rs[i].Lo < rs[j].Lo })
	var out []PortRange
	for _, p := range rs {
		if n := len(out); n > 0 && int(p.Lo) <= int(out[n-1].Hi)+1 {
			if p.Hi > out[n-1].Hi {
				out[n-1].Hi = p.Hi
			}
			continue
		}
		out = append(out, p)
	}
	return out
}

func rangeIn(p PortRange, merged []PortRange) bool {
	for _, m := range merged {
		if m.Lo <= p.Lo && p.Hi <= m.Hi {
			return true
		}
	}
	return false
}

// Intersects reports whether some packet matches both r and o.
func (r Rule) Intersects(o Rule) bool {
	if r.Dir != o.Dir {
		return false
	}
	if !prefixesOverlap(r.From, o.From) || !prefixesOverlap(r.To, o.To) {
		return false
	}
	if rf, of := r.Family(), o.Family(); rf != AnyFamily && of != AnyFamily && rf != of {
		return false
	}
	if rl4, ol4 := r.L4(), o.L4(); rl4 != nil && ol4 != nil {
		common := false
		for _, p := range rl4 {
			common = common || contains(ol4, p)
		}
		if !common {
			return false
		}
	}
	if len(r.Ports) == 0 || len(o.Ports) == 0 {
		return true
	}
	for _, a := range r.Ports {
		for _, b := range o.Ports {
			if a.Lo <= b.Hi && b.Lo <= a.Hi {
				return true
			}
		}
	}
	return false
}

func prefixesOverlap(a, b netip.Prefix) bool {
	return !a.IsValid() || !b.IsValid() || a.Overlaps(b)
}
