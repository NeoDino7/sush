package firewall

import (
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
)

// Foreign rules: the host's own rules that run before sush's chain, read
// back when they are simple (addresses, one tcp/udp port set, accept, drop
// or reject) so that shadow warnings and the SSH guard can weigh them.
// Rules with anything else (interfaces, conntrack, named sets, negation,
// rate limits, other protocols) are skipped: sush cannot tell what they
// match, and they are left to the native tools.

var verdictAction = map[string]Action{"accept": Allow, "drop": Deny, "reject": Reject}

// simple converts an nft rule of only address, tcp/udp dport and l4proto
// matches (plus counter and log) and an accept, drop or reject verdict.
func (nr NftRule) simple(d Direction) (Rule, bool) {
	r := Rule{Dir: d}
	var l4 []string
	portProto, verdict := "", ""
	for _, e := range nr.Expr {
		k, v := exprKey(e)
		switch k {
		case "counter", "log":
		case "accept", "drop", "reject":
			if verdict != "" {
				return Rule{}, false
			}
			verdict = k
		case "match":
			var m struct {
				Op   string
				Left struct {
					Payload *struct{ Protocol, Field string }
					Meta    *struct{ Key string }
				}
				Right json.RawMessage
			}
			if json.Unmarshal(v, &m) != nil || (m.Op != "==" && m.Op != "in") {
				return Rule{}, false
			}
			pl, meta := m.Left.Payload, m.Left.Meta
			switch {
			case meta != nil && meta.Key == "l4proto" && l4 == nil:
				ps, ok := nftStrings(m.Right)
				if !ok {
					return Rule{}, false
				}
				l4 = ps
			case pl != nil && (pl.Protocol == "ip" || pl.Protocol == "ip6") && (pl.Field == "saddr" || pl.Field == "daddr"):
				p, ok := nftPrefix(m.Right, pl.Protocol == "ip6")
				dst := &r.From
				if pl.Field == "daddr" {
					dst = &r.To
				}
				if !ok || dst.IsValid() {
					return Rule{}, false
				}
				*dst = p
			case pl != nil && (pl.Protocol == "tcp" || pl.Protocol == "udp" || pl.Protocol == "th") && pl.Field == "dport" && r.Ports == nil:
				ports, ok := nftPortSet(m.Right)
				if !ok {
					return Rule{}, false
				}
				r.Ports, portProto = ports, pl.Protocol
			default:
				return Rule{}, false
			}
		default:
			return Rule{}, false
		}
	}
	a, ok := verdictAction[verdict]
	if !ok {
		return Rule{}, false
	}
	r.Action = a
	one := func(p string) bool { return len(l4) == 1 && l4[0] == p }
	tcpUDP := len(l4) == 2 && contains(l4, "tcp") && contains(l4, "udp")
	switch {
	case portProto == "tcp" || portProto == "udp":
		if l4 != nil && !one(portProto) {
			return Rule{}, false
		}
		r.Proto = map[string]Proto{"tcp": TCP, "udp": UDP}[portProto]
	case one("tcp"):
		r.Proto = TCP
	case one("udp"):
		r.Proto = UDP
	case l4 == nil || (tcpUDP && portProto == "th"):
		// No protocol, or a port on tcp and udp: the rule's own meaning.
	default:
		return Rule{}, false
	}
	if r.From.IsValid() && r.To.IsValid() && r.From.Addr().Is4() != r.To.Addr().Is4() {
		return Rule{}, false
	}
	return r, true
}

func nftStrings(raw json.RawMessage) ([]string, bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return []string{s}, true
	}
	var set struct{ Set []string }
	if json.Unmarshal(raw, &set) == nil && len(set.Set) > 0 {
		return set.Set, true
	}
	return nil, false
}

func nftPrefix(raw json.RawMessage, v6 bool) (netip.Prefix, bool) {
	var p netip.Prefix
	var s string
	var obj struct {
		Prefix *struct {
			Addr string
			Len  int
		}
	}
	switch {
	case json.Unmarshal(raw, &s) == nil:
		a, err := netip.ParseAddr(s)
		if err != nil {
			return p, false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	case json.Unmarshal(raw, &obj) == nil && obj.Prefix != nil:
		a, err := netip.ParseAddr(obj.Prefix.Addr)
		if err != nil {
			return p, false
		}
		p = netip.PrefixFrom(a, obj.Prefix.Len)
	default:
		return p, false
	}
	if !p.IsValid() || p.Addr().Is6() != v6 || p.Addr().Is4In6() {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

// nftPortSet reads a port, {"range": [a, b]} or {"set": [...]} of those.
func nftPortSet(raw json.RawMessage) ([]PortRange, bool) {
	var set struct{ Set []json.RawMessage }
	if json.Unmarshal(raw, &set) == nil && len(set.Set) > 0 {
		var out []PortRange
		for _, e := range set.Set {
			p, ok := nftPortRange(e)
			if !ok {
				return nil, false
			}
			out = append(out, p)
		}
		return out, true
	}
	p, ok := nftPortRange(raw)
	if !ok {
		return nil, false
	}
	return []PortRange{p}, true
}

func nftPortRange(raw json.RawMessage) (PortRange, bool) {
	var n uint16
	if json.Unmarshal(raw, &n) == nil {
		return PortRange{n, n}, true
	}
	var r struct{ Range []uint16 }
	if json.Unmarshal(raw, &r) == nil && len(r.Range) == 2 && r.Range[0] <= r.Range[1] {
		return PortRange{r.Range[0], r.Range[1]}, true
	}
	return PortRange{}, false
}

// nftForeign returns the simple rules of the host chain that run before the
// jump into sush's chain (or, with no jump yet, before the catch-all that
// the jump will go in front of). In sush's own table nothing of the host
// runs in order before sush, so there are none.
func nftForeign(rs NftRuleset, d Direction) []Rule {
	l, err := locate(rs, d)
	if err != nil || l.own {
		return nil
	}
	var out []Rule
	for _, nr := range rs.RulesIn(l.family, l.table, l.base) {
		if nr.Verdict() == "jump:"+l.chain || (l.hasCatchAll && nr.Handle == l.catchAll) {
			break
		}
		if r, ok := nr.simple(d); ok {
			out = append(out, r)
		}
	}
	return out
}

// iptWords splits an iptables -S line into words; "..." quotes a word, with
// backslash escapes inside.
func iptWords(line string) ([]string, bool) {
	var words []string
	var b strings.Builder
	in, quoted := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quoted && c == '\\' && i+1 < len(line):
			i++
			b.WriteByte(line[i])
		case c == '"':
			quoted, in = !quoted, true
		case c == ' ' && !quoted:
			if in {
				words = append(words, b.String())
				b.Reset()
				in = false
			}
		default:
			b.WriteByte(c)
			in = true
		}
	}
	if quoted {
		return nil, false
	}
	if in {
		words = append(words, b.String())
	}
	return words, true
}

// iptSimple converts an -A line of only -s, -d, -p tcp|udp, --dport(s),
// comment and an ACCEPT, DROP or REJECT target.
func iptSimple(line string, d Direction) (Rule, bool) {
	w, ok := iptWords(line)
	if !ok || len(w) < 2 || w[0] != "-A" {
		return Rule{}, false
	}
	r := Rule{Dir: d}
	proto, target := "", ""
	for i := 2; i < len(w); i++ {
		flag := w[i]
		if i+1 >= len(w) {
			return Rule{}, false
		}
		i++
		v := w[i]
		switch flag {
		case "-s", "-d":
			p, err := netip.ParsePrefix(v)
			if err != nil {
				a, err := netip.ParseAddr(v)
				if err != nil {
					return Rule{}, false
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			if flag == "-s" {
				r.From = p.Masked()
			} else {
				r.To = p.Masked()
			}
		case "-p":
			if v != "tcp" && v != "udp" {
				return Rule{}, false
			}
			proto = v
		case "-m":
			switch v {
			case "tcp", "udp", "multiport":
			case "comment":
				if i+2 >= len(w) || w[i+1] != "--comment" {
					return Rule{}, false
				}
				i += 2
			default:
				return Rule{}, false
			}
		case "--dport", "--dports":
			if r.Ports != nil {
				return Rule{}, false
			}
			for _, part := range strings.Split(v, ",") {
				lo, hi, rng := strings.Cut(part, ":")
				if !rng {
					hi = lo
				}
				a, err1 := strconv.ParseUint(lo, 10, 16)
				b, err2 := strconv.ParseUint(hi, 10, 16)
				if err1 != nil || err2 != nil || a > b {
					return Rule{}, false
				}
				r.Ports = append(r.Ports, PortRange{uint16(a), uint16(b)})
			}
		case "-j":
			target = v
		case "--reject-with":
		default:
			return Rule{}, false
		}
	}
	a, ok := verdictAction[strings.ToLower(target)]
	if !ok || (r.Ports != nil && proto == "") {
		return Rule{}, false
	}
	r.Action = a
	r.Proto = map[string]Proto{"": AnyProto, "tcp": TCP, "udp": UDP}[proto]
	return r, true
}

// foreign returns the simple rules of INPUT or OUTPUT that run before the
// jump into sush's chain, or before the catch-all the jump will precede.
func (t *Iptables) foreign(bin string, d Direction) []Rule {
	chain, parent := iptChains(d)
	out, err := t.query(bin, "-S", parent)
	if err != nil {
		return nil
	}
	rules := lines(out)
	stop := 0
	if i, l := lastVerdictLine(rules, parent); i > 0 && iptCatchAll(l) {
		stop = i
	}
	var res []Rule
	n := 0
	for _, l := range rules {
		if !strings.HasPrefix(l, "-A "+parent+" ") {
			continue
		}
		n++
		if n == stop || strings.HasSuffix(l, "-j "+chain) {
			break
		}
		if r, ok := iptSimple(l, d); ok {
			res = append(res, r)
		}
	}
	return res
}
