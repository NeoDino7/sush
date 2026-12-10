package firewall

import (
	"reflect"
	"strings"
	"testing"

	"github.com/NeoDino7/sush/internal/detect"
	"github.com/NeoDino7/sush/internal/runner"
)

// Foreign rules are the host's own rules that run before sush's chain. The
// simple ones (addresses, tcp/udp ports, accept/drop/reject) are read back
// so that shadow warnings and the SSH guard see them; anything else
// (interfaces, conntrack, sets, negation, rate limits) is skipped.

func ruleStrings(rs []Rule) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.String())
	}
	return out
}

func canon(t *testing.T, ss ...string) []string {
	var out []string
	for _, s := range ss {
		out = append(out, mustRule(t, s).String())
	}
	return out
}

func TestNftForeignRulesParsed(t *testing.T) {
	_, foreign, err := nftWith(t, nftFixture(t, "forms")).Rules()
	if err != nil {
		t.Fatal(err)
	}
	want := canon(t,
		"allow in from 10.0.0.0/8 port 80,443 proto tcp",
		"deny in to 2001:db8::1 port 1000-2000 proto udp",
		"reject in port 53",
		"allow in from 1.2.3.4 port 22,8000-8100 proto tcp",
		"allow in proto tcp",
		"allow in port 22 proto tcp",
	)
	if got := ruleStrings(foreign); !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestNftForeignRulesStopAtJump(t *testing.T) {
	js := withObjects(nftFixture(t, "forms"),
		`{"chain": {"family": "inet", "table": "t", "name": "sush_in", "handle": 30}}`,
		`{"rule": {"family": "inet", "table": "t", "chain": "input", "handle": 20, "expr": [{"jump": {"target": "sush_in"}}]}}`,
		`{"rule": {"family": "inet", "table": "t", "chain": "input", "handle": 21, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 9}}, {"accept": null}]}}`)
	_, foreign, err := nftWith(t, js).Rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range foreign {
		if r.String() == mustRule(t, "allow in port 9 proto tcp").String() {
			t.Fatalf("a rule after the jump runs after sush's rules: %q", ruleStrings(foreign))
		}
	}
	if len(foreign) != 6 {
		t.Fatalf("got %q", ruleStrings(foreign))
	}
}

func TestNftForeignRulesArchStock(t *testing.T) {
	_, foreign, err := nftWith(t, nftFixture(t, "arch-stock")).Rules()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ruleStrings(foreign), canon(t, "allow in port 22 proto tcp"); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
	// sush's own table: nothing of the host runs before it in order.
	_, foreign, _ = nftWith(t, nftFixture(t, "debian-stock")).Rules()
	if len(foreign) != 0 {
		t.Fatalf("own table: %q", ruleStrings(foreign))
	}
}

func TestIptablesForeignRulesParsed(t *testing.T) {
	f := freshIpt("-P INPUT DROP\n" +
		"-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n" +
		"-A INPUT -i lo -j ACCEPT\n" +
		"-A INPUT -p tcp -m tcp --dport 22 -m comment --comment \"allow ssh -j DROP here\" -j ACCEPT\n" +
		"-A INPUT -s 10.0.0.0/8 -p udp -m multiport --dports 53,1000:2000 -j DROP\n" +
		"-A INPUT -s 5.5.5.5/32 -j REJECT --reject-with icmp-port-unreachable\n" +
		"-A INPUT ! -s 1.2.3.4/32 -j DROP\n" +
		"-A INPUT -p icmp -j ACCEPT\n" +
		"-A INPUT -j SUSH-INPUT\n" +
		"-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT\n")
	f.Responses["ip6tables -S INPUT"] = runner.Response{Out: "-P INPUT ACCEPT\n-A INPUT -s 2001:db8::/32 -p tcp -m tcp --dport 443 -j ACCEPT\n"}
	_, foreign, err := newIpt(f, detect.Debian).Rules()
	if err != nil {
		t.Fatal(err)
	}
	want := canon(t,
		"allow in port 22 proto tcp",
		"deny in from 10.0.0.0/8 port 53,1000-2000 proto udp",
		"reject in from 5.5.5.5",
		"allow in from 2001:db8::/32 port 443 proto tcp",
	)
	if got := ruleStrings(foreign); !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestIptablesForeignRulesStopAtCatchAll(t *testing.T) {
	f := freshIpt("-P INPUT ACCEPT\n" +
		"-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n" +
		"-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT\n" +
		"-A INPUT -j REJECT --reject-with icmp-host-prohibited\n")
	// The catch-all is not an earlier rule: the jump goes in front of it.
	_, foreign, _ := newIpt(f, detect.RHEL).Rules()
	if got, want := ruleStrings(foreign), canon(t, "allow in port 22 proto tcp", "allow in port 80 proto tcp"); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestRuleIntersects(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"allow in port 22 proto tcp", "deny in from 5.5.5.5 port 22", true},
		{"allow in port 22 proto tcp", "deny in port 22 proto udp", false},
		{"allow in from 10.0.0.0/8", "deny in from 192.168.0.0/16", false},
		{"allow in from 10.0.0.0/8", "deny in from 10.1.0.0/16 port 80", true},
		{"allow in port 80", "deny in port 81-90", false},
		{"allow in port 80-90", "deny in port 85,100", true},
		{"allow in from 2001:db8::/32", "deny in from 10.0.0.1", false},
		{"allow in", "deny out", false},
		{"allow in port 80", "deny in", true},
		{"allow in to 192.0.2.1", "deny in to 192.0.2.2", false},
	}
	for _, c := range cases {
		a, b := mustRule(t, c.a), mustRule(t, c.b)
		if got := a.Intersects(b); got != c.want {
			t.Errorf("%q x %q = %v", c.a, c.b, got)
		}
		if got := b.Intersects(a); got != c.want {
			t.Errorf("%q x %q = %v (reversed)", c.b, c.a, got)
		}
	}
}

func TestRunWarnsWhenAnEarlierRuleDecidesPart(t *testing.T) {
	h := newHarness(t, &fakeBackend{foreign: rules(t, "allow in port 22 proto tcp")}, nil)
	if code := h.do(Options{}, "deny in from 5.5.5.5 port 22"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	want := `earlier rule "allow in port 22 proto tcp" already decides part of the traffic this rule matches`
	if !strings.Contains(h.err.String(), want) {
		t.Fatalf("err %q", h.err.String())
	}
	h = newHarness(t, &fakeBackend{foreign: rules(t, "allow in port 22 proto tcp")}, nil)
	h.do(Options{}, "allow in from 5.5.5.5 port 22")
	if strings.Contains(h.err.String(), "decides part") {
		t.Fatalf("same action, same outcome: %q", h.err.String())
	}
}
