package firewall

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/NeoDino7/sush/internal/detect"
	"github.com/NeoDino7/sush/internal/runner"
)

var errNoChain = errors.New("exit status 1: iptables: No chain/target/match by that name.")

func iptFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "iptables", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// freshIpt is a host with plain iptables/ip6tables and no sush chains.
func freshIpt(input string) *runner.Fake {
	f := fakeWith(map[string]string{
		"iptables -S INPUT":   input,
		"ip6tables -S INPUT":  "-P INPUT ACCEPT\n",
		"iptables -S OUTPUT":  "-P OUTPUT ACCEPT\n",
		"ip6tables -S OUTPUT": "-P OUTPUT ACCEPT\n",
	})
	for _, k := range []string{"iptables -S SUSH-INPUT", "ip6tables -S SUSH-INPUT", "iptables -S SUSH-OUTPUT", "ip6tables -S SUSH-OUTPUT"} {
		f.Responses[k] = runner.Response{Err: errNoChain}
	}
	return f
}

func newIpt(f *runner.Fake, distro detect.Family, bins ...string) *Iptables {
	m := map[string]bool{}
	for _, b := range bins {
		m[b] = true
	}
	return NewIptables(f, "iptables", "ip6tables", distro, m)
}

func TestIptablesAddFresh(t *testing.T) {
	p, err := newIpt(freshIpt("-P INPUT ACCEPT\n"), detect.Debian).Add(mustRule(t, "allow in from 1.1.1.1 port 53"), false)
	if err != nil {
		t.Fatal(err)
	}
	text := planText(p)
	if strings.Contains(text, "ip6tables") {
		t.Fatal("an IPv4 rule must not touch ip6tables")
	}
	golden(t, "iptables/add-fresh.txt", text)
}

func TestIptablesJumpBeforeReject(t *testing.T) {
	f := freshIpt(iptFixture(t, "S-input-before-jump.txt"))
	p, err := newIpt(f, detect.Debian).Add(mustRule(t, "allow in port 80 proto tcp"), false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(argvs(p), "|"), "iptables -I INPUT 2 -j SUSH-INPUT") {
		t.Fatalf("got %q", argvs(p))
	}
}

func TestIptablesCatchAllIsAWhitelist(t *testing.T) {
	cases := []struct {
		input, want string
	}{
		{"-P INPUT ACCEPT\n-A INPUT -m set --match-set bl src -j DROP\n", "iptables -A INPUT -j SUSH-INPUT"},
		{"-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -m limit --limit 5/min -m comment --comment last -j REJECT --reject-with icmp-host-prohibited\n", "iptables -I INPUT 2 -j SUSH-INPUT"},
		{"-P INPUT ACCEPT\n-A INPUT -j DROP\n-A INPUT -j LOG\n", "iptables -A INPUT -j SUSH-INPUT"},
	}
	for _, tc := range cases {
		p, err := newIpt(freshIpt(tc.input), detect.Debian).Add(mustRule(t, "allow in from 1.1.1.1"), false)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(argvs(p), "|"), tc.want) {
			t.Errorf("%q: got %q, want %q", tc.input, argvs(p), tc.want)
		}
	}
}

func TestIptablesMultiport(t *testing.T) {
	p, err := newIpt(freshIpt("-P INPUT ACCEPT\n"), detect.Debian).Add(mustRule(t, "deny in port 80,443,8000-8100 proto tcp"), false)
	if err != nil {
		t.Fatal(err)
	}
	last := strings.Join(p.Cmds[len(p.Cmds)-1].Argv, " ")
	if !strings.Contains(last, "-p tcp -m multiport --dports 80,443,8000:8100") || !strings.HasPrefix(last, "ip6tables") {
		t.Fatalf("got %q", last)
	}
}

func TestIptablesAnyFamilyUsesBoth(t *testing.T) {
	p, err := newIpt(freshIpt("-P INPUT ACCEPT\n"), detect.Debian).Add(mustRule(t, "deny in port 23"), false)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "iptables/add-any-family.txt", planText(p))
}

func TestIptablesExistingSetup(t *testing.T) {
	f := fakeWith(map[string]string{
		"iptables -S SUSH-INPUT": iptFixture(t, "S-sush-input.txt"),
		"iptables -S INPUT":      iptFixture(t, "S-input.txt"),
	})
	p, err := newIpt(f, detect.Debian).Add(mustRule(t, "reject out to 192.0.2.1 proto udp"), false)
	if err == nil {
		t.Fatalf("SUSH-OUTPUT queries are unanswered in this fake, expected an error, got %q", argvs(p))
	}
	p, err = newIpt(f, detect.Debian).Add(mustRule(t, "allow in from 192.0.2.0/24 proto udp"), false)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"iptables -A SUSH-INPUT -s 192.0.2.0/24 -p udp -m comment --comment sush: allow in from 192.0.2.0/24 proto udp -j ACCEPT"}
	if got := argvs(p); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestIptablesRules(t *testing.T) {
	f := fakeWith(map[string]string{
		"iptables -S SUSH-INPUT":  iptFixture(t, "S-sush-input.txt"),
		"ip6tables -S SUSH-INPUT": iptFixture(t, "S6-sush-input.txt"),
		"iptables -S SUSH-OUTPUT": iptFixture(t, "S-sush-output.txt"),
	})
	f.Responses["ip6tables -S SUSH-OUTPUT"] = runner.Response{Err: errNoChain}
	sush, foreign, err := newIpt(f, detect.Debian).Rules()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range sush {
		got = append(got, r.String())
	}
	want := []string{
		"allow in from 1.1.1.1 port 53",
		"deny in port 80,443,8000-8100 proto tcp",
		"reject in port 8000-8100 proto tcp",
		"deny in from 9.9.9.9",
		"deny in port 23",
		"allow in from 2001:db8::/32 port 22 proto tcp",
	}
	if len(got) < len(want) || !reflect.DeepEqual(got[:len(want)], want) || foreign != nil {
		t.Fatalf("got %q", got)
	}
	for _, s := range got[len(want):] {
		if !strings.Contains(s, " out") {
			t.Fatalf("after the inbound rules only outbound ones may follow: %q", got)
		}
	}
}

func TestIptComment(t *testing.T) {
	cases := []struct{ line, want string }{
		{`-A CMT -m comment --comment sush-base -j ACCEPT`, "sush-base"},
		{`-A CMT -m comment --comment "sush: allow in from 1.1.1.1 port 53" -j ACCEPT`, "sush: allow in from 1.1.1.1 port 53"},
		{`-A CMT -m comment --comment "has\"dq" -j ACCEPT`, `has"dq`},
		{`-A CMT -m comment --comment "back\\slash" -j ACCEPT`, `back\slash`},
		{`-A CMT -j ACCEPT`, ""},
	}
	for _, tc := range cases {
		if got := iptComment(tc.line); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.line, got, tc.want)
		}
	}
}

func TestIptablesDelete(t *testing.T) {
	f := fakeWith(map[string]string{
		"iptables -S SUSH-INPUT":  iptFixture(t, "S-sush-input.txt"),
		"ip6tables -S SUSH-INPUT": iptFixture(t, "S6-sush-input.txt"),
		"iptables -S INPUT":       iptFixture(t, "S-input.txt"),
		"ip6tables -S INPUT":      "-P INPUT ACCEPT\n-A INPUT -j SUSH-INPUT\n",
	})
	n := newIpt(f, detect.Debian)
	r := mustRule(t, "allow in from 1.1.1.1 port 53")
	p, err := n.Delete(r, false)
	if err != nil {
		t.Fatal(err)
	}
	add, err := n.Add(r, false)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.ReplaceAll(strings.Join(argvs(add), "|"), " -A SUSH-INPUT ", " -D SUSH-INPUT ")
	if got := strings.Join(argvs(p), "|"); got != want {
		t.Fatalf("delete %q\nwant   %q", got, want)
	}
	// Only the binary holding the rule gets a -D: deny in port 23 is in both,
	// the IPv6 rule only in ip6tables.
	p, err = n.Delete(mustRule(t, "allow in from 2001:db8::/32 port 22 proto tcp"), false)
	if err != nil || len(p.Cmds) != 1 || p.Cmds[0].Argv[0] != "ip6tables" {
		t.Fatalf("got %q, %v", argvs(p), err)
	}
	if _, err := n.Delete(mustRule(t, "deny in port 81"), false); err == nil || !strings.Contains(err.Error(), "no sush rule") {
		t.Fatalf("got %v", err)
	}
}

func TestIptablesDefault(t *testing.T) {
	cases := []struct {
		input string
		want  Policy
	}{
		{"-P INPUT ACCEPT\n", PolicyAllow},
		{"-P INPUT DROP\n", PolicyDeny},
		{iptFixture(t, "S-input.txt"), PolicyDeny},
	}
	for _, tc := range cases {
		got, err := newIpt(freshIpt(tc.input), detect.Debian).Default(In)
		if err != nil || got != tc.want {
			t.Errorf("%q: got %v, %v", tc.input, got, err)
		}
	}
}

func TestIptablesSetDefaultIncludesSetup(t *testing.T) {
	p, err := newIpt(freshIpt("-P INPUT ACCEPT\n"), detect.Debian).SetDefault(PolicyDeny, In, false)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "iptables/default-deny-fresh.txt", planText(p))
	got := argvs(p)
	if got[len(got)-1] != "ip6tables -P INPUT DROP" {
		t.Fatalf("got %q", got)
	}
}

func TestIptablesPersist(t *testing.T) {
	save := map[string]string{"iptables-save": "*filter\nCOMMIT\n", "ip6tables-save": "*filter\nCOMMIT\n"}
	cases := []struct {
		distro  detect.Family
		bins    []string
		rhelCfg bool
		cmds    []string
		warn    string
	}{
		{detect.Debian, []string{"netfilter-persistent"}, false, []string{"tee /etc/iptables/rules.v4", "tee /etc/iptables/rules.v6"}, ""},
		{detect.Debian, nil, false, nil, "iptables-persistent"},
		{detect.RHEL, []string{"systemctl"}, true, []string{"tee /etc/sysconfig/iptables", "tee /etc/sysconfig/ip6tables", "systemctl enable iptables ip6tables"}, ""},
		{detect.RHEL, nil, false, nil, "iptables-services"},
		{detect.Arch, []string{"systemctl"}, false, []string{"tee /etc/iptables/iptables.rules", "tee /etc/iptables/ip6tables.rules", "systemctl enable iptables ip6tables"}, ""},
		{detect.Unknown, nil, false, nil, "will not survive a reboot"},
	}
	for _, tc := range cases {
		f := fakeWith(save)
		if tc.rhelCfg {
			f.Responses["test -f /etc/sysconfig/iptables-config"] = runner.Response{}
		} else {
			f.Responses["test -f /etc/sysconfig/iptables-config"] = runner.Response{Err: errors.New("exit status 1")}
		}
		p, err := newIpt(f, tc.distro, tc.bins...).Persist()
		if err != nil {
			t.Fatal(err)
		}
		if got := argvs(p); strings.Join(got, "|") != strings.Join(tc.cmds, "|") {
			t.Errorf("%s %v: got %q, want %q", tc.distro, tc.bins, got, tc.cmds)
		}
		if tc.warn != "" && !strings.Contains(strings.Join(p.Warnings, "\n"), tc.warn) {
			t.Errorf("%s: warnings %q lack %q", tc.distro, p.Warnings, tc.warn)
		}
		for _, c := range p.Cmds {
			if strings.HasPrefix(c.Argv[0], "tee") && c.Stdin != "*filter\nCOMMIT\n" {
				t.Errorf("tee stdin %q", c.Stdin)
			}
			if c.Argv[0] == "systemctl" && !c.Optional {
				t.Error("systemctl enable must be optional")
			}
		}
	}
}

func TestIptablesBaselineIsEssentialOnly(t *testing.T) {
	p, err := newIpt(freshIpt("-P INPUT DROP\n"), detect.Debian).Add(mustRule(t, "allow in port 80 proto tcp"), false)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(argvs(p), "\n")
	for _, want := range []string{
		"iptables -A SUSH-INPUT -p icmp -m icmp --icmp-type echo-request -m comment --comment sush-base -j ACCEPT",
		"iptables -A SUSH-INPUT -p udp -m udp --sport 67 --dport 68 -m comment --comment sush-base -j ACCEPT",
		"ip6tables -A SUSH-INPUT -p ipv6-icmp -m icmp6 --icmpv6-type packet-too-big -m comment --comment sush-base -j ACCEPT",
		"ip6tables -A SUSH-INPUT -p ipv6-icmp -m icmp6 --icmpv6-type neighbour-solicitation -m hl --hl-eq 255 -m comment --comment sush-base -j ACCEPT",
		"ip6tables -A SUSH-INPUT -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 143 -m comment --comment sush-base -j ACCEPT",
		"ip6tables -A SUSH-INPUT -s fe80::/10 -p udp -m udp --sport 547 --dport 546 -m comment --comment sush-base -j ACCEPT",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("plan lacks %s", want)
		}
	}
	for _, bad := range []string{"-p icmp -m comment", "-p ipv6-icmp -m comment"} {
		if strings.Contains(s, bad) {
			t.Errorf("inbound must not accept every ICMP type: %s", bad)
		}
	}
}
