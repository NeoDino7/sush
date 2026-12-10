package firewall

import (
	"reflect"
	"strings"
	"testing"

	"github.com/NeoDino7/sush/internal/detect"
)

const nftList = "nft -j list ruleset"

func nftWith(t *testing.T, js string) *Nft {
	t.Helper()
	return NewNft(fakeWith(map[string]string{nftList: js}), detect.Debian, true)
}

func scriptLines(t *testing.T, p Plan) []string {
	t.Helper()
	if len(p.Cmds) != 1 || strings.Join(p.Cmds[0].Argv, " ") != "nft -f -" {
		t.Fatalf("want one nft -f - command, got:\n%s", planText(p))
	}
	return strings.Split(strings.TrimRight(p.Cmds[0].Stdin, "\n"), "\n")
}

const sushRule80 = `{"rule": {"family": "inet", "table": "sush", "chain": "sush_in", "handle": 12, "comment": "sush: allow in port 80", "expr": [{"accept": null}]}}`

func TestNftAddOwnTableFresh(t *testing.T) {
	p, err := nftWith(t, "").Add(mustRule(t, "allow in from 1.1.1.1 port 53"), false)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "nft/add-own-fresh.txt", planText(p))
}

func TestNftAddArchHost(t *testing.T) {
	p, err := nftWith(t, nftFixture(t, "arch-stock")).Add(mustRule(t, "allow in port 80"), false)
	if err != nil {
		t.Fatal(err)
	}
	text := planText(p)
	for _, want := range []string{"add chain inet filter sush_in", "insert rule inet filter input position 10 jump sush_in"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q", want)
		}
	}
	golden(t, "nft/add-arch-host.txt", text)
}

func TestNftAddExistingSetup(t *testing.T) {
	p, err := nftWith(t, nftFixture(t, "sush-own")).Add(mustRule(t, "deny in from 10.0.0.0/8"), false)
	if err != nil {
		t.Fatal(err)
	}
	lines := scriptLines(t, p)
	want := []string{`add rule inet sush sush_in ip saddr 10.0.0.0/8 drop comment "sush: deny in from 10.0.0.0/8"`}
	if !reflect.DeepEqual(lines, want) {
		t.Fatalf("got %q", lines)
	}
}

func TestNftAddOutOwnTable(t *testing.T) {
	p, err := nftWith(t, nftFixture(t, "debian-stock")).Add(mustRule(t, "deny out to 192.0.2.0/24"), false)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "nft/add-out-own.txt", planText(p))
}

func TestNftMatches(t *testing.T) {
	cases := []struct{ rule, tail string }{
		{"deny in port 22 proto tcp", "tcp dport 22 drop"},
		{"reject out to 2001:db8::/32 port 80,443", "ip6 daddr 2001:db8::/32 meta l4proto { tcp, udp } th dport { 80, 443 } reject"},
		{"allow in proto udp", "meta l4proto udp accept"},
		{"allow in port 8000-8100 proto tcp", "tcp dport 8000-8100 accept"},
		{"allow in from 10.0.0.0/8 to 10.1.2.3", "ip saddr 10.0.0.0/8 ip daddr 10.1.2.3 accept"},
		{"allow in", "accept"},
	}
	for _, tc := range cases {
		if got := nftMatches(mustRule(t, tc.rule)); got != tc.tail {
			t.Errorf("%q: got %q, want %q", tc.rule, got, tc.tail)
		}
	}
}

func TestNftDelete(t *testing.T) {
	n := nftWith(t, withObjects(nftFixture(t, "sush-own"), sushRule80))
	p, err := n.Delete(mustRule(t, "allow in port 80"), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Cmds) != 1 || strings.Join(p.Cmds[0].Argv, " ") != "nft delete rule inet sush sush_in handle 12" {
		t.Fatalf("got:\n%s", planText(p))
	}
	if _, err := n.Delete(mustRule(t, "deny in port 81"), false); err == nil || !strings.Contains(err.Error(), "no sush rule") {
		t.Fatalf("got %v", err)
	}
}

func TestNftRules(t *testing.T) {
	sush, foreign, err := nftWith(t, withObjects(nftFixture(t, "sush-own"), sushRule80)).Rules()
	if err != nil {
		t.Fatal(err)
	}
	if len(sush) != 1 || sush[0].String() != "allow in port 80" || foreign != nil {
		t.Fatalf("sush %v foreign %v", sush, foreign)
	}
}

func TestNftDefault(t *testing.T) {
	cases := []struct {
		fixture string
		dir     Direction
		want    Policy
	}{
		{"sush-own", In, PolicyAllow},
		{"arch-stock", In, PolicyDeny},
		{"debian-stock", In, PolicyAllow},
		{"", In, PolicyAllow},
	}
	for _, tc := range cases {
		js := ""
		if tc.fixture != "" {
			js = nftFixture(t, tc.fixture)
		}
		got, err := nftWith(t, js).Default(tc.dir)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %v, %v; want %v", tc.fixture, got, err, tc.want)
		}
	}
}

func TestNftSetDefault(t *testing.T) {
	p, err := nftWith(t, nftFixture(t, "sush-own")).SetDefault(PolicyDeny, In, false)
	if err != nil {
		t.Fatal(err)
	}
	if lines := scriptLines(t, p); !reflect.DeepEqual(lines, []string{"chain inet sush input { policy drop; }"}) {
		t.Fatalf("got %q", lines)
	}
	p, err = nftWith(t, nftFixture(t, "arch-stock")).SetDefault(PolicyDeny, In, false)
	if err != nil {
		t.Fatal(err)
	}
	lines := scriptLines(t, p)
	if lines[len(lines)-1] != "chain inet filter input { policy drop; }" {
		t.Fatalf("got %q", lines)
	}
	p, err = nftWith(t, "").SetDefault(PolicyDeny, In, false)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "nft/default-deny-fresh.txt", planText(p))
}

func TestNftSetDefaultAllowWarnsAboutCatchAll(t *testing.T) {
	p, err := nftWith(t, nftFixture(t, "arch-stock")).SetDefault(PolicyAllow, In, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(p.Warnings, "\n"), "still rejects") {
		t.Fatalf("warnings %q", p.Warnings)
	}
}

func TestNftTwoDroppers(t *testing.T) {
	_, err := nftWith(t, nftFixture(t, "two-droppers")).Add(mustRule(t, "allow in port 80"), false)
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"2 rulesets drop traffic", "inet filter input", "inet other input"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
}

func TestNftStickyHostChain(t *testing.T) {
	js := withObjects(nftFixture(t, "two-droppers"),
		`{"chain": {"family": "inet", "table": "filter", "name": "sush_in", "handle": 40}}`,
		`{"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 41, "expr": [{"jump": {"target": "sush_in"}}]}}`)
	p, err := nftWith(t, js).Add(mustRule(t, "allow in port 80"), false)
	if err != nil {
		t.Fatalf("sush_in already lives in inet filter, so no refusal: %v", err)
	}
	if lines := scriptLines(t, p); len(lines) != 1 || !strings.HasPrefix(lines[0], "add rule inet filter sush_in ") {
		t.Fatalf("got %q", lines)
	}
}

const ipHostJSON = `{"nftables": [
{"chain": {"family": "ip", "table": "fw", "name": "in", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}
]}`

func TestNftIPOnlyHostTable(t *testing.T) {
	n := nftWith(t, ipHostJSON)
	if _, err := n.Add(mustRule(t, "allow in from 2001:db8::1"), false); err == nil || !strings.Contains(err.Error(), "only sees IPv4") {
		t.Fatalf("got %v", err)
	}
	p, err := n.Add(mustRule(t, "allow in port 22 proto tcp"), false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(p.Warnings, "\n"), "IPv4 only") {
		t.Fatalf("warnings %q", p.Warnings)
	}
	golden(t, "nft/add-ip-host.txt", planText(p))
}

// fail2ban's table drops banned addresses only: sush must not move into it.
func TestNftNeverAdoptsBlocklistTable(t *testing.T) {
	p, err := nftWith(t, nftFixture(t, "debian-f2b")).Add(mustRule(t, "allow in port 80"), false)
	if err != nil {
		t.Fatal(err)
	}
	if s := strings.Join(scriptLines(t, p), "\n"); strings.Contains(s, "f2b") || !strings.Contains(s, "add table inet sush") {
		t.Fatalf("script:\n%s", s)
	}
	p, err = nftWith(t, nftFixture(t, "arch-f2b")).Add(mustRule(t, "allow in port 80"), false)
	if err != nil {
		t.Fatalf("arch stock plus fail2ban is one firewall: %v", err)
	}
	if s := strings.Join(scriptLines(t, p), "\n"); strings.Contains(s, "f2b") || !strings.Contains(s, "add chain inet filter sush_in") {
		t.Fatalf("script:\n%s", s)
	}
}

// The baseline keeps a deny-by-default host working (ufw's before rules):
// essential ICMP only, neighbor discovery at hop limit 255, MLD from
// link-local, and DHCP client replies. Not every ICMP type.
func TestNftBaselineIsEssentialOnly(t *testing.T) {
	p, err := nftWith(t, nftFixture(t, "debian-stock")).SetDefault(PolicyDeny, In, false)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(scriptLines(t, p), "\n")
	for _, want := range []string{
		`icmp type { destination-unreachable, time-exceeded, parameter-problem, echo-request } accept comment "sush-base"`,
		`icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request } accept comment "sush-base"`,
		`ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept comment "sush-base"`,
		`ip6 saddr fe80::/10 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } accept comment "sush-base"`,
		`udp sport 67 udp dport 68 accept comment "sush-base"`,
		`ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept comment "sush-base"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %s\n%s", want, s)
		}
	}
	if strings.Contains(s, "meta l4proto { icmp, ipv6-icmp } accept") {
		t.Errorf("inbound must not accept every ICMP type:\n%s", s)
	}
	p, err = nftWith(t, nftFixture(t, "debian-stock")).SetDefault(PolicyDeny, Out, false)
	if err != nil {
		t.Fatal(err)
	}
	s = strings.Join(scriptLines(t, p), "\n")
	for _, want := range []string{`udp sport 68 udp dport 67 accept`, `udp sport 546 udp dport 547 accept`, `meta l4proto { icmp, ipv6-icmp } accept`} {
		if !strings.Contains(s, want) {
			t.Errorf("outbound script lacks %s\n%s", want, s)
		}
	}
}

func TestNftBaselineFollowsTableFamily(t *testing.T) {
	p, err := nftWith(t, ipHostJSON).Add(mustRule(t, "allow in port 80 proto tcp"), false)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(scriptLines(t, p), "\n")
	if strings.Contains(s, "icmpv6") || strings.Contains(s, "ip6 ") || !strings.Contains(s, "icmp type {") || !strings.Contains(s, "udp sport 67 udp dport 68") {
		t.Fatalf("an ip table gets the IPv4 baseline only:\n%s", s)
	}
}
