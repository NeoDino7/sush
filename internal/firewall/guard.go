package firewall

import (
	"net/netip"
	"strconv"
	"strings"
)

// Session is the SSH connection sush is running in.
type Session struct {
	Client, Server netip.Addr
	Port           uint16
}

// SessionFromEnv reads SSH_CONNECTION ("client cport server sport").
func SessionFromEnv(getenv func(string) string) (Session, bool) {
	f := strings.Fields(getenv("SSH_CONNECTION"))
	if len(f) != 4 {
		return Session{}, false
	}
	c, err1 := netip.ParseAddr(f[0])
	s, err2 := netip.ParseAddr(f[2])
	p, err3 := strconv.ParseUint(f[3], 10, 16)
	if err1 != nil || err2 != nil || err3 != nil || p == 0 {
		return Session{}, false
	}
	return Session{Client: c.WithZone("").Unmap(), Server: s.WithZone("").Unmap(), Port: uint16(p)}, true
}

// Verdict is the simulated fate of the SSH session's packets.
type Verdict int

const (
	Allowed Verdict = iota
	Dropped
	Unknown
)

func (v Verdict) String() string {
	switch v {
	case Dropped:
		return "dropped"
	case Unknown:
		return "unknown"
	}
	return "allowed"
}

func addrIn(p netip.Prefix, a netip.Addr) bool {
	return !p.IsValid() || p.Contains(a)
}

// matchesSession reports whether r matches a new inbound tcp packet of s.
func (r Rule) matchesSession(s Session) bool {
	if r.Dir != In || !addrIn(r.From, s.Client) || !addrIn(r.To, s.Server) {
		return false
	}
	if l4 := r.L4(); l4 != nil && !contains(l4, "tcp") {
		return false
	}
	if len(r.Ports) == 0 {
		return true
	}
	return rangeIn(PortRange{s.Port, s.Port}, r.Ports)
}

// Simulate runs the session's packet through rules in order; the first
// matching rule decides, then the default policy.
func Simulate(rules []Rule, def Policy, defKnown bool, s Session) Verdict {
	for _, r := range rules {
		if r.matchesSession(s) {
			if r.Action == Allow {
				return Allowed
			}
			return Dropped
		}
	}
	if !defKnown {
		return Unknown
	}
	if def == PolicyDeny {
		return Dropped
	}
	return Allowed
}

// SessionRule is the narrow allow that keeps the session reachable.
func SessionRule(s Session) Rule {
	return Rule{
		Action: Allow,
		Dir:    In,
		From:   netip.PrefixFrom(s.Client, s.Client.BitLen()),
		Ports:  []PortRange{{s.Port, s.Port}},
		Proto:  TCP,
	}
}

// Shadowing returns the first earlier rule that already matches everything r
// matches, so r would never be reached.
func Shadowing(earlier []Rule, r Rule) (Rule, bool) {
	for _, e := range earlier {
		if e.Covers(r) {
			return e, true
		}
	}
	return Rule{}, false
}

// PartlyDecided returns the first earlier rule with a different action that
// matches part of what r matches: that part never reaches r.
func PartlyDecided(earlier []Rule, r Rule) (Rule, bool) {
	for _, e := range earlier {
		if e.Action != r.Action && e.Intersects(r) {
			return e, true
		}
	}
	return Rule{}, false
}
