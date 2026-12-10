package firewall

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/NeoDino7/sush/internal/runner"
)

func fwdFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "firewalld", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const (
	fwZone     = "firewall-cmd --zone public"
	fwPermZone = "firewall-cmd --permanent --zone public"
)

// fwdFake is a running firewalld 1.3.4 with zone public.
func fwdFake(t *testing.T, runtime, permanent, policies string) *runner.Fake {
	t.Helper()
	return fakeWith(map[string]string{
		"firewall-cmd --get-default-zone":                              "public\n",
		fwZone + " --list-rich-rules":                                  runtime,
		fwPermZone + " --list-rich-rules":                              permanent,
		fwZone + " --list-services":                                    "cockpit dhcpv6-client ssh\n",
		fwZone + " --list-ports":                                       "8080/tcp\n",
		"firewall-cmd --info-service ssh":                              fwdFixture(t, "info-service-ssh.txt"),
		"firewall-cmd --info-service cockpit":                          fwdFixture(t, "info-service-cockpit.txt"),
		"firewall-cmd --info-service dhcpv6-client":                    fwdFixture(t, "info-service-dhcpv6-client.txt"),
		"firewall-cmd --permanent --get-policies":                      policies,
		fwPermZone + " --get-target":                                   "default\n",
		"firewall-cmd --policy sush-out --list-rich-rules":             "\n",
		"firewall-cmd --permanent --policy sush-out --list-rich-rules": "\n",
		"firewall-cmd --permanent --policy sush-out --get-target":      "CONTINUE\n",
	})
}

func TestRenderRich(t *testing.T) {
	cases := []struct {
		rule string
		want []string
	}{
		{"allow in from 1.1.1.1 port 53", []string{
			`rule priority="1000" family="ipv4" source address="1.1.1.1" port port="53" protocol="tcp" accept`,
			`rule priority="1000" family="ipv4" source address="1.1.1.1" port port="53" protocol="udp" accept`}},
		{"deny in port 80,443 proto tcp", []string{
			`rule priority="1000" port port="80" protocol="tcp" drop`,
			`rule priority="1000" port port="443" protocol="tcp" drop`}},
		{"reject out to 2001:db8::/32", []string{`rule priority="1000" family="ipv6" destination address="2001:db8::/32" reject`}},
		{"allow in proto udp", []string{`rule priority="1000" protocol value="udp" accept`}},
		{"allow in port 8000-8100 proto udp", []string{`rule priority="1000" port port="8000-8100" protocol="udp" accept`}},
	}
	for _, tc := range cases {
		if got := renderRich(mustRule(t, tc.rule), 1000); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", tc.rule, got, tc.want)
		}
	}
}

func TestRichRoundTrip(t *testing.T) {
	for _, tc := range validRules {
		r := mustRule(t, tc.words)
		got := groupRich(renderRich(r, 1005), r.Dir)
		if len(got) != 1 || got[0].String() != r.String() {
			t.Errorf("%s: got %v", r, canons(got))
		}
	}
}

func TestParseRich(t *testing.T) {
	r, prio, ok := parseRich(`rule family="ipv4" source address="5.5.5.5" drop`)
	if !ok || prio != 0 || r.String() != "deny in from 5.5.5.5" {
		t.Fatalf("got %v %d %v", r, prio, ok)
	}
	r, prio, ok = parseRich(`rule priority="-10" family="ipv4" source address="9.9.9.9" accept`)
	if !ok || prio != -10 || r.String() != "allow in from 9.9.9.9" {
		t.Fatalf("got %v %d %v", r, prio, ok)
	}
	for _, s := range []string{
		`rule family="ipv4" source address="5.5.5.5" service name="ssh" accept`,
		`rule family="ipv4" source address="5.5.5.5" log prefix="x" level="info" drop`,
		`rule family="ipv4" source NOT address="5.5.5.5" drop`,
		`rule family="ipv4" source address="5.5.5.5" source-port port="53" protocol="udp" accept`,
		`rule priority="1000" port port="53" protocol="sctp" accept`,
	} {
		if _, _, ok := parseRich(s); ok {
			t.Errorf("must not parse: %s", s)
		}
	}
}

func TestGroupRichFixture(t *testing.T) {
	var list []string
	for _, l := range strings.Split(fwdFixture(t, "list-rich-rules.txt"), "\n") {
		list = append(list, l)
	}
	want := []string{
		"allow in from 1.1.1.1 port 53",
		"deny in port 80 proto tcp",
		"reject in port 8000-8100 proto udp",
		"reject in to 2001:db8::/32",
		"allow in proto udp",
	}
	if got := canons(groupRich(list, In)); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestNextPriority(t *testing.T) {
	list := "rule priority=\"5\" drop\nrule priority=\"-10\" accept\nrule priority=\"1003\" port port=\"1\" protocol=\"tcp\" drop\n"
	if got := nextPriority(list); got != 1004 {
		t.Fatalf("got %d", got)
	}
	if got := nextPriority("\n"); got != 1000 {
		t.Fatalf("got %d", got)
	}
}

func TestFirewalldAddTemp(t *testing.T) {
	f := fwdFake(t, fwdFixture(t, "list-rich-rules.txt"), fwdFixture(t, "list-rich-rules-permanent.txt"), "allow-host-ipv6\n")
	r := mustRule(t, "allow in from 1.1.1.1 port 22 proto tcp")
	p, err := NewFirewalld(f, "1.3.4").Add(r, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := argvs(p); !reflect.DeepEqual(got, []string{fwZone + ` --add-rich-rule rule priority="1005" family="ipv4" source address="1.1.1.1" port port="22" protocol="tcp" accept`}) {
		t.Fatalf("got %q", got)
	}
	p, err = NewFirewalld(f, "1.3.4").Add(mustRule(t, "allow in port 53"), false)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "firewalld/add.txt", planText(p))
	got := argvs(p)
	if len(got) != 4 || strings.Contains(got[1], "--permanent") || !strings.Contains(got[2], "--permanent") {
		t.Fatalf("runtime first, then permanent: %q", got)
	}
}

func TestFirewalldOutCreatesPolicy(t *testing.T) {
	f := fwdFake(t, "\n", "\n", "allow-host-ipv6\n")
	p, err := NewFirewalld(f, "1.3.4").Add(mustRule(t, "deny out to 9.9.9.9 port 53 proto udp"), false)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "firewalld/add-out-new-policy.txt", planText(p))
	got := argvs(p)
	want := []string{
		"firewall-cmd --permanent --new-policy sush-out",
		"firewall-cmd --permanent --policy sush-out --add-ingress-zone HOST",
		"firewall-cmd --permanent --policy sush-out --add-egress-zone ANY",
		"firewall-cmd --reload",
	}
	if !reflect.DeepEqual(got[:4], want) {
		t.Fatalf("got %q", got)
	}
}

func TestFirewalldOldVersion(t *testing.T) {
	_, err := NewFirewalld(fwdFake(t, "\n", "\n", ""), "0.8.2").Add(mustRule(t, "deny out port 25"), false)
	if err == nil || !strings.Contains(err.Error(), "0.9") {
		t.Fatalf("got %v", err)
	}
}

func TestFirewalldDelete(t *testing.T) {
	f := fwdFake(t, fwdFixture(t, "list-rich-rules.txt"), fwdFixture(t, "list-rich-rules-permanent.txt"), "allow-host-ipv6\n")
	p, err := NewFirewalld(f, "1.3.4").Delete(mustRule(t, "allow in from 1.1.1.1 port 53"), false)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "firewalld/delete.txt", planText(p))
	if n := len(p.Cmds); n != 4 {
		t.Fatalf("2 runtime + 2 permanent removals, got %d", n)
	}
	if _, err := NewFirewalld(f, "1.3.4").Delete(mustRule(t, "deny in from 5.5.5.5"), false); err == nil || !strings.Contains(err.Error(), "no sush rule") {
		t.Fatalf("a foreign rich rule is not a sush rule: %v", err)
	}
}

func TestFirewalldRules(t *testing.T) {
	f := fwdFake(t, fwdFixture(t, "list-rich-rules.txt"), "\n", "allow-host-ipv6 sush-out\n")
	f.Responses["firewall-cmd --policy sush-out --list-rich-rules"] = runner.Response{Out: `rule priority="1000" family="ipv4" destination address="9.9.9.9" port port="53" protocol="udp" drop` + "\n"}
	sush, foreign, err := NewFirewalld(f, "1.3.4").Rules()
	if err != nil {
		t.Fatal(err)
	}
	wantSush := []string{
		"allow in from 1.1.1.1 port 53",
		"deny in port 80 proto tcp",
		"reject in port 8000-8100 proto udp",
		"reject in to 2001:db8::/32",
		"allow in proto udp",
		"deny out to 9.9.9.9 port 53 proto udp",
	}
	if got := canons(sush); !reflect.DeepEqual(got, wantSush) {
		t.Errorf("sush %q", got)
	}
	// Foreign: rich rules below the sush range by priority, then zone ports
	// and services (dhcpv6-client is skipped: it has a destination).
	wantForeign := []string{
		"allow in from 9.9.9.9",
		"deny in from 5.5.5.5",
		"allow in port 8080 proto tcp",
		"allow in port 9090 proto tcp",
		"allow in port 22 proto tcp",
	}
	if got := canons(foreign); !reflect.DeepEqual(got, wantForeign) {
		t.Errorf("foreign %q", got)
	}
}

func TestFirewalldDefault(t *testing.T) {
	f := fwdFake(t, "\n", "\n", "allow-host-ipv6\n")
	fw := NewFirewalld(f, "1.3.4")
	if p, err := fw.Default(In); err != nil || p != PolicyDeny {
		t.Fatalf("zone target default rejects: %v %v", p, err)
	}
	if p, err := fw.Default(Out); err != nil || p != PolicyAllow {
		t.Fatalf("no sush-out policy: %v %v", p, err)
	}
	f.Responses[fwPermZone+" --get-target"] = runner.Response{Out: "ACCEPT\n"}
	if p, _ := fw.Default(In); p != PolicyAllow {
		t.Fatal("ACCEPT target allows")
	}
}

func TestFirewalldSetDefault(t *testing.T) {
	f := fwdFake(t, "\n", "\n", "allow-host-ipv6\n")
	if _, err := NewFirewalld(f, "1.3.4").SetDefault(PolicyDeny, In, true); err == nil || !strings.Contains(err.Error(), "only permanently") {
		t.Fatalf("got %v", err)
	}
	p, err := NewFirewalld(f, "1.3.4").SetDefault(PolicyDeny, In, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := argvs(p); !reflect.DeepEqual(got, []string{fwPermZone + " --set-target DROP", "firewall-cmd --reload"}) {
		t.Fatalf("got %q", got)
	}
	if !strings.Contains(strings.Join(p.Warnings, ""), "--temp") {
		t.Fatalf("reload warning missing: %q", p.Warnings)
	}
}

// Rich rules go into the default zone only; traffic firewalld puts in
// another active zone (by interface or source) never sees them.
func TestFirewalldWarnsAboutOtherActiveZones(t *testing.T) {
	f := fwdFake(t, "", "", "")
	f.Responses["firewall-cmd --get-active-zones"] = runner.Response{Out: "internal\n  interfaces: lo\npublic\n  interfaces: eth0\ntrusted\n  sources: 10.0.0.0/8\n"}
	fw := NewFirewalld(f, "1.3.4")
	want := "zones besides the default zone public are active: internal (interfaces: lo), trusted (sources: 10.0.0.0/8); sush rules apply only to traffic in public"
	p, err := fw.Add(mustRule(t, "allow in port 80"), false)
	if err != nil || !strings.Contains(strings.Join(p.Warnings, "\n"), want) {
		t.Fatalf("add: %q %v", p.Warnings, err)
	}
	p, err = fw.SetDefault(PolicyDeny, In, false)
	if err != nil || !strings.Contains(strings.Join(p.Warnings, "\n"), want) {
		t.Fatalf("default: %q %v", p.Warnings, err)
	}

	// firewalld 2.x marks the default zone; only the default active: quiet.
	f.Responses["firewall-cmd --get-active-zones"] = runner.Response{Out: "public (default)\n  interfaces: eth0\n"}
	p, _ = fw.Add(mustRule(t, "allow in port 80"), false)
	if strings.Contains(strings.Join(p.Warnings, "\n"), "zones besides") {
		t.Fatalf("only the default zone is active: %q", p.Warnings)
	}
}
