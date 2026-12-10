package firewall

import (
	"errors"
	"strings"
	"testing"

	"github.com/NeoDino7/sush/internal/detect"
)

func facts(bins ...string) detect.Facts {
	f := detect.Facts{Bins: map[string]bool{}, Distro: detect.Distro{Family: detect.Debian}}
	for _, b := range bins {
		f.Bins[b] = true
	}
	return f
}

func TestAuto(t *testing.T) {
	all := []string{"ufw", "firewall-cmd", "nft", "iptables", "ip6tables", "iptables-legacy", "ip6tables-legacy", "iptables-nft", "ip6tables-nft"}
	cases := []struct {
		name    string
		f       func() detect.Facts
		fixture string
		want    string // backend name, or "error: <substring>"
		why     string
		warn    string
	}{
		{"ufw active", func() detect.Facts { f := facts(all...); f.UFWActive = true; return f }, "debian-stock", "ufw", "ufw is active", ""},
		{"firewalld", func() detect.Facts { f := facts(all...); f.Firewalld = true; return f }, "debian-stock", "firewalld", "firewalld is running", ""},
		{"both", func() detect.Facts { f := facts(all...); f.UFWActive, f.Firewalld = true, true; return f }, "debian-stock", "error: both active", "", ""},
		{"legacy drops", func() detect.Facts { f := facts(all...); f.IptDrops = []string{"iptables-legacy"}; return f }, "debian-stock", "iptables", "iptables-legacy", ""},
		{"arch stock", func() detect.Facts { return facts(all...) }, "arch-stock", "nft", "", ""},
		{"legacy plus arch", func() detect.Facts { f := facts(all...); f.IptDrops = []string{"iptables-legacy"}; return f }, "arch-stock", "error: 2 rulesets", "", ""},
		{"one nft family", func() detect.Facts {
			f := facts(all...)
			f.IptDrops = []string{"iptables-nft", "ip6tables-nft"}
			return f
		}, "debian-stock", "iptables", "", ""},
		{"only iptables", func() detect.Facts { return facts("iptables") }, "", "iptables", "only iptables", ""},
		{"nothing", func() detect.Facts { return facts() }, "", "error: no firewall tool", "", ""},
		{"sticky nft", func() detect.Facts { f := facts(all...); f.IptDrops = []string{"iptables-nft"}; return f }, "sush-own", "nft", "already live in nftables", "iptables-nft"},
		{"sticky iptables", func() detect.Facts {
			f := facts(all...)
			f.IptSush = []string{"iptables-legacy"}
			f.IptDrops = []string{"iptables-legacy"}
			return f
		}, "arch-stock", "iptables", "already live in iptables", "inet filter"},
		{"arch plus fail2ban", func() detect.Facts { return facts(all...) }, "arch-f2b", "nft", "", ""},
		{"manager wins over sticky", func() detect.Facts { f := facts(all...); f.UFWActive = true; return f }, "sush-own", "ufw", "", "earlier backend"},
	}
	for _, tc := range cases {
		rs := NftRuleset{}
		if tc.fixture != "" {
			rs = loadNft(t, tc.fixture)
		}
		c, err := Auto(tc.f(), rs)
		if want, ok := strings.CutPrefix(tc.want, "error: "); ok {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: got %+v, %v; want error %q", tc.name, c, err, want)
			}
			continue
		}
		if err != nil || c.Name != tc.want || !strings.Contains(c.Why, tc.why) {
			t.Errorf("%s: got %+v, %v; want %s (%s)", tc.name, c, err, tc.want, tc.why)
		}
		if tc.warn != "" && !strings.Contains(strings.Join(c.Warnings, "\n"), tc.warn) {
			t.Errorf("%s: warnings %q lack %q", tc.name, c.Warnings, tc.warn)
		}
	}
}

func TestChooseForcedWarns(t *testing.T) {
	f := facts("ufw", "nft")
	f.UFWActive = true
	c, err := Choose("nft", f, NftRuleset{}, nil)
	if err != nil || c.Name != "nft" || !strings.Contains(strings.Join(c.Warnings, ""), "ufw is active") {
		t.Fatalf("got %+v, %v", c, err)
	}
}

func TestChooseForcedMissing(t *testing.T) {
	if _, err := Choose("firewalld", facts("nft"), NftRuleset{}, nil); err == nil {
		t.Fatal("firewalld without firewall-cmd must fail")
	}
	if _, err := Choose("firewalld", facts("firewall-cmd"), NftRuleset{}, nil); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("stopped firewalld: %v", err)
	}
	if _, err := Choose("iptables", facts("nft"), NftRuleset{}, nil); err == nil {
		t.Fatal("iptables without a binary must fail")
	}
}

func TestChooseAsk(t *testing.T) {
	f := facts("nft", "iptables", "ip6tables")
	var seen []Candidate
	var def Choice
	ask := func(cs []Candidate, d Choice) (string, error) {
		seen, def = cs, d
		return "iptables", nil
	}
	c, err := Choose("ask", f, NftRuleset{}, ask)
	if err != nil || c.Name != "iptables" {
		t.Fatalf("got %+v, %v", c, err)
	}
	names := ""
	for _, x := range seen {
		names += x.Name + " "
	}
	if !strings.Contains(names, "nft") || def.Name != "nft" {
		t.Fatalf("candidates %q, default %+v", names, def)
	}
	bad := func([]Candidate, Choice) (string, error) { return "pf", nil }
	if _, err := Choose("ask", f, NftRuleset{}, bad); err == nil {
		t.Fatal("pf is not a candidate")
	}
	failing := func([]Candidate, Choice) (string, error) { return "", errors.New("no terminal") }
	if _, err := Choose("ask", f, NftRuleset{}, failing); err == nil {
		t.Fatal("ask errors propagate")
	}
}

func TestNewBackendIptablesVariant(t *testing.T) {
	f := facts("iptables-legacy", "ip6tables-legacy", "iptables-nft", "ip6tables-nft", "iptables", "ip6tables")
	f.IptDrops = []string{"iptables-legacy", "ip6tables-legacy"}
	b, err := NewBackend("iptables", f, fakeWith(nil))
	if err != nil {
		t.Fatal(err)
	}
	ipt, ok := b.(*Iptables)
	if !ok || ipt.v4 != "iptables-legacy" || ipt.v6 != "ip6tables-legacy" {
		t.Fatalf("got %#v", b)
	}
	f.IptDrops = nil
	b, _ = NewBackend("iptables", f, fakeWith(nil))
	if ipt := b.(*Iptables); ipt.v4 != "iptables" || ipt.v6 != "ip6tables" {
		t.Fatalf("plain preferred when nothing drops: %#v", ipt)
	}
	for _, name := range []string{"ufw", "firewalld", "nft"} {
		if b, err := NewBackend(name, f, fakeWith(nil)); err != nil || b.Name() != name {
			t.Fatalf("%s: %v %v", name, b, err)
		}
	}
	if _, err := NewBackend("pf", f, fakeWith(nil)); err == nil {
		t.Fatal("unknown backend")
	}
}
