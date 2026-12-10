package detect

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/NeoDino7/sush/internal/runner"
)

func lookSet(names ...string) func(string) bool {
	set := map[string]bool{}
	for _, n := range names {
		set[n] = true
	}
	return func(n string) bool { return set[n] }
}

func TestGather(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.Response{
		"ufw status":          {Out: "Status: active\n"},
		"nft -j list ruleset": {Out: `{"nftables":[]}`},
		"iptables-nft -S":     {Out: "-P INPUT ACCEPT\n"},
		"ip6tables-nft -S":    {Out: "-P INPUT ACCEPT\n"},
	}}
	// Plain iptables exists too, as on Debian, but must not be probed.
	got := Gather(f, lookSet("ufw", "nft", "iptables", "ip6tables", "iptables-nft", "ip6tables-nft"), "ID=debian\n")

	if got.Distro.Family != Debian {
		t.Errorf("Distro.Family = %q, want %q", got.Distro.Family, Debian)
	}
	if !got.Bins["ufw"] || !got.Bins["iptables-nft"] || got.Bins["firewall-cmd"] || got.Bins["iptables-legacy"] {
		t.Errorf("Bins = %v", got.Bins)
	}
	if !got.UFWActive {
		t.Error("UFWActive = false, want true")
	}
	if got.Firewalld {
		t.Error("Firewalld = true, want false")
	}
	if got.NftJSON != `{"nftables":[]}` {
		t.Errorf("NftJSON = %q", got.NftJSON)
	}
	if len(got.IptDrops) != 0 {
		t.Errorf("IptDrops = %v, want empty", got.IptDrops)
	}
	if len(got.IptSush) != 0 {
		t.Errorf("IptSush = %v, want empty", got.IptSush)
	}
	if len(got.Problems) != 0 {
		t.Errorf("Problems = %v, want empty", got.Problems)
	}
	for _, c := range f.Queried {
		if k := strings.Join(c.Argv, " "); k == "iptables -S" || k == "ip6tables -S" {
			t.Errorf("queried plain %q although a suffixed variant exists", k)
		}
	}
}

func TestGatherIptSush(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.Response{
		"iptables-nft -S":  {Out: "-P INPUT ACCEPT\n-N SUSH-INPUT\n-A INPUT -j SUSH-INPUT\n"},
		"ip6tables-nft -S": {Out: "-P INPUT ACCEPT\n"},
	}}
	got := Gather(f, lookSet("iptables-nft", "ip6tables-nft"), "ID=arch\n")

	if want := []string{"iptables-nft"}; !reflect.DeepEqual(got.IptSush, want) {
		t.Errorf("IptSush = %v, want %v", got.IptSush, want)
	}
	if len(got.IptDrops) != 0 {
		t.Errorf("IptDrops = %v, want empty", got.IptDrops)
	}
	if len(got.Problems) != 0 {
		t.Errorf("Problems = %v, want empty", got.Problems)
	}
}

func TestGatherRecordsProblems(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.Response{
		"ufw status": {Err: errors.New("sudo: a password is required")},
	}}
	got := Gather(f, lookSet("ufw"), "ID=ubuntu\nID_LIKE=debian\n")

	if want := []string{"ufw status: sudo: a password is required"}; !reflect.DeepEqual(got.Problems, want) {
		t.Errorf("Problems = %q, want %q", got.Problems, want)
	}
	if got.UFWActive {
		t.Error("UFWActive = true, want false")
	}
}

func TestGatherFirewalldPlainIptables(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.Response{
		"firewall-cmd --state":   {Out: "running\n"},
		"firewall-cmd --version": {Out: "1.3.4\n"},
		"iptables -S":            {Out: "-P INPUT ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n"},
		"ip6tables -S":           {Out: "-P INPUT ACCEPT\n-P OUTPUT DROP\n"},
	}}
	got := Gather(f, lookSet("firewall-cmd", "iptables", "ip6tables"), "ID=rocky\nID_LIKE=\"rhel centos fedora\"\n")

	if !got.Firewalld {
		t.Error("Firewalld = false, want true")
	}
	if got.FirewalldVersion != "1.3.4" {
		t.Errorf("FirewalldVersion = %q, want %q", got.FirewalldVersion, "1.3.4")
	}
	if got.UFWActive {
		t.Error("UFWActive = true, want false")
	}
	if want := []string{"iptables", "ip6tables"}; !reflect.DeepEqual(got.IptDrops, want) {
		t.Errorf("IptDrops = %v, want %v", got.IptDrops, want)
	}
	if len(got.Problems) != 0 {
		t.Errorf("Problems = %v, want empty", got.Problems)
	}
}

func TestIptablesDrops(t *testing.T) {
	cases := []struct {
		save, chain string
		want        bool
	}{
		{"-P INPUT ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited", "INPUT", true},
		{"-P INPUT DROP", "INPUT", true},
		{"-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT", "INPUT", false},
		{"-A OUTPUT -j DROP", "INPUT", false},
		{"-P INPUT ACCEPT\n-A INPUT -s 1.2.3.4/32 -j DROP", "INPUT", false},
		{"-P INPUT ACCEPT\n-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\n-A f2b-sshd -s 5.6.7.8/32 -j REJECT --reject-with icmp-port-unreachable\n-A f2b-sshd -j RETURN", "INPUT", false},
		{"-P INPUT ACCEPT\n-A INPUT -s 1.2.3.4/32 -j DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -m limit --limit 5/min -j REJECT", "INPUT", true},
	}
	for _, c := range cases {
		if got := IptablesDrops(c.save, c.chain); got != c.want {
			t.Errorf("IptablesDrops(%q, %q) = %v, want %v", c.save, c.chain, got, c.want)
		}
	}
}

func TestGatherFirewalldStoppedIsNotAProblem(t *testing.T) {
	f := &runner.Fake{Responses: map[string]runner.Response{
		"firewall-cmd --state":   {Out: "not running\n", Err: errors.New("exit status 252")},
		"firewall-cmd --version": {Out: "1.3.4\n"},
	}}
	got := Gather(f, lookSet("firewall-cmd"), "ID=almalinux\nID_LIKE=\"rhel centos fedora\"\n")
	if got.Firewalld {
		t.Error("Firewalld = true, want false")
	}
	if len(got.Problems) != 0 {
		t.Errorf("Problems = %q, want none: a stopped firewalld is a normal state", got.Problems)
	}
}
