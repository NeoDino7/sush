package firewall

import (
	"encoding/json"
	"fmt"
	"strings"
)

// NftChain is one chain from `nft -j list ruleset` (encoding/json matches
// nft's lowercase keys). Regular chains have an empty Type and Hook.
type NftChain struct {
	Family, Table, Name, Type, Hook, Policy string
	Prio, Handle                            int
}

// NftRule is one rule from `nft -j list ruleset`.
type NftRule struct {
	Family, Table, Chain string
	Handle               int
	Comment              string
	Expr                 []json.RawMessage
}

// NftRuleset holds chains and rules in listing order.
type NftRuleset struct {
	Chains []NftChain
	Rules  []NftRule
}

// ParseNftJSON parses `nft -j list ruleset` output; "" is an empty ruleset.
func ParseNftJSON(s string) (NftRuleset, error) {
	var rs NftRuleset
	if strings.TrimSpace(s) == "" {
		return rs, nil
	}
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(s), &doc); err != nil {
		return rs, fmt.Errorf("parse nft JSON: %v", err)
	}
	for _, obj := range doc.Nftables {
		if raw, ok := obj["chain"]; ok {
			var c NftChain
			if err := json.Unmarshal(raw, &c); err != nil {
				return rs, fmt.Errorf("parse nft chain: %v", err)
			}
			rs.Chains = append(rs.Chains, c)
		}
		if raw, ok := obj["rule"]; ok {
			var r NftRule
			if err := json.Unmarshal(raw, &r); err != nil {
				return rs, fmt.Errorf("parse nft rule: %v", err)
			}
			rs.Rules = append(rs.Rules, r)
		}
	}
	return rs, nil
}

// RulesIn returns the rules of one chain in listing order.
func (rs NftRuleset) RulesIn(family, table, chain string) []NftRule {
	var out []NftRule
	for _, r := range rs.Rules {
		if r.Family == family && r.Table == table && r.Chain == chain {
			out = append(out, r)
		}
	}
	return out
}

// HasChain reports whether the chain exists.
func (rs NftRuleset) HasChain(family, table, chain string) bool {
	for _, c := range rs.Chains {
		if c.Family == family && c.Table == table && c.Name == chain {
			return true
		}
	}
	return false
}

// FindChain returns the first chain with this name outside iptables-managed
// tables (used to find where sush_in / sush_out already live).
func (rs NftRuleset) FindChain(name string) (NftChain, bool) {
	for _, c := range rs.Chains {
		if c.Name == name && !rs.IptablesManaged(c.Family, c.Table) {
			return c, true
		}
	}
	return NftChain{}, false
}

// IptablesManaged reports whether iptables-nft owns the table: family ip or
// ip6 with an INPUT, OUTPUT or FORWARD chain.
func (rs NftRuleset) IptablesManaged(family, table string) bool {
	if family != "ip" && family != "ip6" {
		return false
	}
	for _, c := range rs.Chains {
		if c.Family == family && c.Table == table && (c.Name == "INPUT" || c.Name == "OUTPUT" || c.Name == "FORWARD") {
			return true
		}
	}
	return false
}

// ForeignBaseChains lists filter base chains on the hook that sush did not
// create and iptables-nft does not manage.
func (rs NftRuleset) ForeignBaseChains(hook string) []NftChain {
	var out []NftChain
	for _, c := range rs.Chains {
		switch {
		case c.Type != "filter" || c.Hook != hook:
		case c.Family != "inet" && c.Family != "ip" && c.Family != "ip6":
		case c.Family == "inet" && c.Table == "sush":
		case rs.IptablesManaged(c.Family, c.Table):
		default:
			out = append(out, c)
		}
	}
	return out
}

// Filters reports whether the chain is a firewall rather than a blocklist:
// its policy drops, or whatever reaches its end is dropped or rejected (a
// trailing catch-all, also behind a final unconditional jump or goto).
// Chains that drop only specific traffic, like fail2ban's or crowdsec's,
// do not filter: sush never moves into them and they never compete with
// the real firewall.
func (rs NftRuleset) Filters(c NftChain) bool {
	if c.Policy == "drop" {
		return true
	}
	seen := map[string]bool{}
	var ends func(chain string) bool
	ends = func(chain string) bool {
		if seen[chain] || chain == "sush_in" || chain == "sush_out" {
			return false
		}
		seen[chain] = true
		rules := rs.RulesIn(c.Family, c.Table, chain)
		for i := len(rules) - 1; i >= 0; i-- {
			v := rules[i].Verdict()
			if v == "" {
				continue
			}
			if rules[i].IsCatchAll() {
				return true
			}
			t, ok := strings.CutPrefix(v, "jump:")
			if !ok {
				t, ok = strings.CutPrefix(v, "goto:")
			}
			return ok && rules[i].unconditional() && ends(t)
		}
		return false
	}
	return ends(c.Name)
}

// unconditional reports whether the rule has no matches: only counter, log
// and its verdict.
func (r NftRule) unconditional() bool {
	for _, e := range r.Expr {
		switch k, _ := exprKey(e); k {
		case "counter", "log", "jump", "goto":
		default:
			return false
		}
	}
	return true
}

func exprKey(raw json.RawMessage) (string, json.RawMessage) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || len(m) != 1 {
		return "", nil
	}
	for k, v := range m {
		return k, v
	}
	return "", nil
}

// Verdict returns accept, drop, reject, jump:<chain>, goto:<chain> or "".
// iptables-nft xt targets ACCEPT, DROP and REJECT map to the same words.
func (r NftRule) Verdict() string {
	verdict := ""
	for _, e := range r.Expr {
		k, v := exprKey(e)
		switch k {
		case "accept", "drop", "reject":
			verdict = k
		case "jump", "goto":
			var t struct{ Target string }
			if json.Unmarshal(v, &t) == nil {
				verdict = k + ":" + t.Target
			}
		case "xt":
			var t struct{ Type, Name string }
			if json.Unmarshal(v, &t) == nil && t.Type == "target" {
				switch t.Name {
				case "ACCEPT", "DROP", "REJECT":
					verdict = strings.ToLower(t.Name)
				}
			}
		}
	}
	return verdict
}

// IsCatchAll reports whether the rule drops or rejects everything that
// reaches it: only counter, limit, log and `meta pkttype` matches besides
// the verdict.
func (r NftRule) IsCatchAll() bool {
	v := r.Verdict()
	if v != "drop" && v != "reject" {
		return false
	}
	for _, e := range r.Expr {
		k, val := exprKey(e)
		switch k {
		case "counter", "limit", "log", "drop", "reject":
		case "xt":
			var t struct{ Type string }
			if json.Unmarshal(val, &t) != nil || t.Type != "target" {
				return false
			}
		case "match":
			var m struct {
				Left struct {
					Meta *struct{ Key string }
				}
			}
			if json.Unmarshal(val, &m) != nil || m.Left.Meta == nil || m.Left.Meta.Key != "pkttype" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// CatchAllHandle finds a trailing catch-all drop/reject: scanning from the
// end, verdict-less rules (counters) are skipped and the first rule with a
// verdict must be a catch-all.
func CatchAllHandle(rules []NftRule) (int, bool) {
	for i := len(rules) - 1; i >= 0; i-- {
		if rules[i].Verdict() == "" {
			continue
		}
		if rules[i].IsCatchAll() {
			return rules[i].Handle, true
		}
		return 0, false
	}
	return 0, false
}
