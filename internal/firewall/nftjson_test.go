package firewall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func nftFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "nft", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func loadNft(t *testing.T, name string) NftRuleset {
	t.Helper()
	rs, err := ParseNftJSON(nftFixture(t, name))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return rs
}

func chainNames(cs []NftChain) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Family+" "+c.Table+" "+c.Name)
	}
	return out
}

func TestParseNftJSONEmpty(t *testing.T) {
	rs, err := ParseNftJSON("")
	if err != nil || len(rs.Chains) != 0 || len(rs.Rules) != 0 {
		t.Fatalf("got %+v, %v", rs, err)
	}
	if _, err := ParseNftJSON("{not json"); err == nil {
		t.Fatal("bad JSON must error")
	}
}

func TestArchStock(t *testing.T) {
	rs := loadNft(t, "arch-stock")
	fc := rs.ForeignBaseChains("input")
	if got := chainNames(fc); len(got) != 1 || got[0] != "inet filter input" {
		t.Fatalf("foreign input chains = %v", got)
	}
	if !rs.Filters(fc[0]) {
		t.Fatal("arch input chain drops")
	}
	rules := rs.RulesIn("inet", "filter", "input")
	h, ok := CatchAllHandle(rules)
	if !ok {
		t.Fatal("expected a catch-all")
	}
	for i, r := range rules {
		if r.Handle == h {
			if r.Verdict() != "reject" {
				t.Fatalf("catch-all verdict = %q", r.Verdict())
			}
			if i+1 >= len(rules) || rules[i+1].Verdict() != "" {
				t.Fatal("expected a verdict-less rule after the catch-all")
			}
		}
	}
	if h != 10 {
		t.Fatalf("catch-all handle = %d, want 10", h)
	}
	// "ct state invalid drop" is a drop but not a catch-all.
	if rules[0].Verdict() != "drop" || rules[0].IsCatchAll() {
		t.Fatalf("first rule: verdict %q catch-all %v", rules[0].Verdict(), rules[0].IsCatchAll())
	}
}

func TestDebianStock(t *testing.T) {
	rs := loadNft(t, "debian-stock")
	fc := rs.ForeignBaseChains("input")
	if len(fc) != 1 || rs.Filters(fc[0]) {
		t.Fatalf("foreign = %v", chainNames(fc))
	}
	if _, ok := CatchAllHandle(rs.RulesIn("inet", "filter", "input")); ok {
		t.Fatal("no catch-all expected")
	}
}

func TestIptablesNft(t *testing.T) {
	rs := loadNft(t, "iptables-nft")
	if !rs.IptablesManaged("ip", "filter") {
		t.Fatal("ip filter is iptables-managed")
	}
	if fc := rs.ForeignBaseChains("input"); len(fc) != 0 {
		t.Fatalf("foreign = %v", chainNames(fc))
	}
	rules := rs.RulesIn("ip", "filter", "INPUT")
	if h, ok := CatchAllHandle(rules); !ok || h != 3 {
		t.Fatalf("xt REJECT catch-all: %d %v", h, ok)
	}
}

func TestTwoDroppers(t *testing.T) {
	rs := loadNft(t, "two-droppers")
	fc := rs.ForeignBaseChains("input")
	if len(fc) != 2 {
		t.Fatalf("foreign = %v", chainNames(fc))
	}
	for _, c := range fc {
		if !rs.Filters(c) {
			t.Fatalf("%s does not drop", c.Table)
		}
	}
}

func TestSushOwnHidden(t *testing.T) {
	rs := loadNft(t, "sush-own")
	if fc := rs.ForeignBaseChains("input"); len(fc) != 0 {
		t.Fatalf("foreign = %v", chainNames(fc))
	}
	if !rs.HasChain("inet", "sush", "sush_in") {
		t.Fatal("sush_in missing")
	}
	in := rs.RulesIn("inet", "sush", "sush_in")
	if len(in) != 3 {
		t.Fatalf("sush_in has %d rules", len(in))
	}
	for _, r := range in {
		if !strings.HasPrefix(r.Comment, "sush-base") {
			t.Fatalf("comment %q", r.Comment)
		}
	}
	if v := rs.RulesIn("inet", "sush", "input")[0].Verdict(); v != "jump:sush_in" {
		t.Fatalf("verdict %q", v)
	}
	c, ok := rs.FindChain("sush_in")
	if !ok || c.Table != "sush" {
		t.Fatalf("FindChain: %+v %v", c, ok)
	}
	if _, ok := rs.FindChain("nope"); ok {
		t.Fatal("FindChain found a missing chain")
	}
}

const jumpDropJSON = `{"nftables": [
{"chain": {"family": "inet", "table": "hand", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
{"chain": {"family": "inet", "table": "hand", "name": "mine", "handle": 2}},
{"rule": {"family": "inet", "table": "hand", "chain": "input", "handle": 3, "expr": [{"jump": {"target": "mine"}}]}},
{"rule": {"family": "inet", "table": "hand", "chain": "mine", "handle": 4, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}}, {"drop": null}]}}
]}`

func TestFiltersIgnoresMatchSpecificDrops(t *testing.T) {
	rs, err := ParseNftJSON(jumpDropJSON)
	if err != nil {
		t.Fatal(err)
	}
	fc := rs.ForeignBaseChains("input")
	if len(fc) != 1 || rs.Filters(fc[0]) {
		t.Fatalf("a jump into a chain that drops only tcp/22 is a blocklist, not the firewall: %v", chainNames(fc))
	}
}

const jumpCatchAllJSON = `{"nftables": [
{"chain": {"family": "inet", "table": "hand", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
{"chain": {"family": "inet", "table": "hand", "name": "mine", "handle": 2}},
{"rule": {"family": "inet", "table": "hand", "chain": "input", "handle": 3, "expr": [{"jump": {"target": "mine"}}]}},
{"rule": {"family": "inet", "table": "hand", "chain": "mine", "handle": 4, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}}, {"accept": null}]}},
{"rule": {"family": "inet", "table": "hand", "chain": "mine", "handle": 5, "expr": [{"reject": null}]}}
]}`

func TestFiltersFollowsTrailingJump(t *testing.T) {
	rs, err := ParseNftJSON(jumpCatchAllJSON)
	if err != nil {
		t.Fatal(err)
	}
	fc := rs.ForeignBaseChains("input")
	if len(fc) != 1 || !rs.Filters(fc[0]) {
		t.Fatalf("a trailing jump into a chain ending in a catch-all reject filters: %v", chainNames(fc))
	}
}

func TestFiltersIgnoresFail2ban(t *testing.T) {
	for name, want := range map[string]string{"debian-f2b": "", "arch-f2b": "inet filter input"} {
		rs := loadNft(t, name)
		var got []string
		for _, c := range rs.ForeignBaseChains("input") {
			if rs.Filters(c) {
				got = append(got, c.Family+" "+c.Table+" "+c.Name)
			}
		}
		if strings.Join(got, ",") != want {
			t.Errorf("%s: filtering chains %q, want %q", name, got, want)
		}
	}
}

func TestIsCatchAllRejectsMatchingRule(t *testing.T) {
	rs, err := ParseNftJSON(jumpDropJSON)
	if err != nil {
		t.Fatal(err)
	}
	r := rs.RulesIn("inet", "hand", "mine")[0]
	if r.Verdict() != "drop" || r.IsCatchAll() {
		t.Fatalf("verdict %q, catch-all %v", r.Verdict(), r.IsCatchAll())
	}
}
