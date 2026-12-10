package firewall

import (
	"reflect"
	"strings"
	"testing"

	"github.com/NeoDino7/sush/internal/detect"
	"github.com/NeoDino7/sush/internal/runner"
)

// Rules added with --temp carry a "sush-temp: " tag so that saving the live
// ruleset for a later permanent change leaves them out: --temp means gone
// after a reboot, whatever happens in between.

func TestParseTag(t *testing.T) {
	r, ok := parseTag("sush-temp: allow in port 80")
	if !ok || !r.Temp || r.String() != "allow in port 80" {
		t.Fatalf("temp: %+v %v", r, ok)
	}
	r, ok = parseTag("sush: deny out to 9.9.9.9")
	if !ok || r.Temp || r.String() != "deny out to 9.9.9.9" {
		t.Fatalf("permanent: %+v %v", r, ok)
	}
	for _, c := range []string{"sush-base", "allow sshd", "sush: nonsense"} {
		if _, ok := parseTag(c); ok {
			t.Errorf("%q is not a sush rule tag", c)
		}
	}
	if tagFor(mustRule(t, "allow in port 80"), true) != "sush-temp: allow in port 80" || tagFor(mustRule(t, "allow in port 80"), false) != "sush: allow in port 80" {
		t.Fatal("tagFor")
	}
}

const nftTempRule = `{"rule": {"family": "inet", "table": "sush", "chain": "sush_in", "handle": 7, "comment": "sush-temp: allow in port 8080 proto tcp", "expr": [{"accept": null}]}}`

func TestNftTempRules(t *testing.T) {
	n := nftWith(t, nftFixture(t, "sush-own"))
	p, err := n.Add(mustRule(t, "allow in port 8080 proto tcp"), true)
	if err != nil {
		t.Fatal(err)
	}
	if s := strings.Join(scriptLines(t, p), "\n"); !strings.Contains(s, `comment "sush-temp: allow in port 8080 proto tcp"`) {
		t.Fatalf("script:\n%s", s)
	}

	n = nftWith(t, withObjects(nftFixture(t, "sush-own"), nftTempRule))
	sush, _, err := n.Rules()
	if err != nil || len(sush) != 1 || !sush[0].Temp || sush[0].String() != "allow in port 8080 proto tcp" {
		t.Fatalf("rules %+v %v", sush, err)
	}
	p, err = n.Delete(mustRule(t, "allow in port 8080 proto tcp"), false)
	if err != nil || !reflect.DeepEqual(argvs(p), []string{"nft delete rule inet sush sush_in handle 7"}) {
		t.Fatalf("delete %q %v", argvs(p), err)
	}
	p, err = n.Promote(mustRule(t, "allow in port 8080 proto tcp"))
	if err != nil {
		t.Fatal(err)
	}
	want := `replace rule inet sush sush_in handle 7 tcp dport 8080 accept comment "sush: allow in port 8080 proto tcp"`
	if s := strings.Join(scriptLines(t, p), "\n"); s != want {
		t.Fatalf("promote script:\n%s\nwant\n%s", s, want)
	}
}

func TestNftPersistLeavesTempRulesOut(t *testing.T) {
	f := fakeWith(map[string]string{
		nftList: nftFixture(t, "sush-own"),
		"nft -s list table inet sush": "table inet sush {\n\tchain sush_in {\n" +
			"\t\ttcp dport 443 accept comment \"sush: allow in port 443 proto tcp\"\n" +
			"\t\ttcp dport 8080 accept comment \"sush-temp: allow in port 8080 proto tcp\"\n\t}\n}\n",
		"cat /etc/nftables.conf": "include \"/etc/sush/sush.nft\"\n",
	})
	p, err := NewNft(f, detect.Debian, false).Persist()
	if err != nil {
		t.Fatal(err)
	}
	snap := p.Cmds[1].Stdin
	if strings.Contains(snap, "8080") || !strings.Contains(snap, "dport 443") {
		t.Fatalf("snapshot:\n%s", snap)
	}
}

func TestTempDefaultRefusedWhereTheSaveWouldKeepIt(t *testing.T) {
	if _, err := nftWith(t, nftFixture(t, "sush-own")).SetDefault(PolicyDeny, In, true); err == nil || !strings.Contains(err.Error(), "drop --temp") {
		t.Fatalf("nft: %v", err)
	}
	if _, err := newIpt(freshIpt("-P INPUT ACCEPT\n"), detect.Debian).SetDefault(PolicyDeny, In, true); err == nil || !strings.Contains(err.Error(), "drop --temp") {
		t.Fatalf("iptables: %v", err)
	}
}

const iptTempInput = "-N SUSH-INPUT\n" +
	"-A SUSH-INPUT -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment sush-base -j ACCEPT\n" +
	"-A SUSH-INPUT -p tcp -m tcp --dport 443 -m comment --comment \"sush: allow in port 443 proto tcp\" -j ACCEPT\n" +
	"-A SUSH-INPUT -p tcp -m tcp --dport 9 -m comment --comment \"sush-temp: allow in port 9\" -j ACCEPT\n" +
	"-A SUSH-INPUT -p udp -m udp --dport 9 -m comment --comment \"sush-temp: allow in port 9\" -j ACCEPT\n"

func TestIptablesTempRules(t *testing.T) {
	f := freshIpt("-P INPUT ACCEPT\n-A INPUT -j SUSH-INPUT\n")
	f.Responses["iptables -S SUSH-INPUT"] = runner.Response{Out: iptTempInput}
	ipt := newIpt(f, detect.Debian, "netfilter-persistent")

	p, err := ipt.Add(mustRule(t, "allow in port 7 proto tcp"), true)
	if err != nil || !strings.Contains(strings.Join(argvs(p), "\n"), "--comment sush-temp: allow in port 7 proto tcp -j ACCEPT") {
		t.Fatalf("add temp %q %v", argvs(p), err)
	}
	sush, _, err := ipt.Rules()
	if err != nil || len(sush) != 2 || sush[0].Temp || !sush[1].Temp {
		t.Fatalf("rules %+v %v", sush, err)
	}
	p, err = ipt.Delete(mustRule(t, "allow in port 9"), false)
	if err != nil || !strings.Contains(strings.Join(argvs(p), "\n"), "iptables -D SUSH-INPUT -p tcp --dport 9 -m comment --comment sush-temp: allow in port 9 -j ACCEPT") {
		t.Fatalf("delete must name the comment the rule has: %q %v", argvs(p), err)
	}
	p, err = ipt.Promote(mustRule(t, "allow in port 9"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"iptables -R SUSH-INPUT 3 -p tcp --dport 9 -m comment --comment sush: allow in port 9 -j ACCEPT",
		"iptables -R SUSH-INPUT 4 -p udp --dport 9 -m comment --comment sush: allow in port 9 -j ACCEPT",
	}
	if !reflect.DeepEqual(argvs(p), want) {
		t.Fatalf("promote %q", argvs(p))
	}
}

func TestIptablesPersistLeavesTempRulesOut(t *testing.T) {
	f := freshIpt("-P INPUT ACCEPT\n")
	save := "*filter\n:INPUT ACCEPT [0:0]\n" +
		"-A SUSH-INPUT -p tcp -m tcp --dport 443 -m comment --comment \"sush: allow in port 443 proto tcp\" -j ACCEPT\n" +
		"-A SUSH-INPUT -p tcp -m tcp --dport 9 -m comment --comment \"sush-temp: allow in port 9\" -j ACCEPT\nCOMMIT\n"
	f.Responses["iptables-save"] = runner.Response{Out: save}
	f.Responses["ip6tables-save"] = runner.Response{Out: "*filter\nCOMMIT\n"}
	p, err := newIpt(f, detect.Debian, "netfilter-persistent").Persist()
	if err != nil {
		t.Fatal(err)
	}
	if got := argvs(p); !reflect.DeepEqual(got, []string{"tee /etc/iptables/rules.v4", "tee /etc/iptables/rules.v6"}) {
		t.Fatalf("debian writes what netfilter-persistent loads: %q", got)
	}
	if s := p.Cmds[0].Stdin; strings.Contains(s, "dport 9 ") || !strings.Contains(s, "dport 443") {
		t.Fatalf("saved:\n%s", s)
	}
}

func TestFirewalldRuntimeOnlyRulesAreTemp(t *testing.T) {
	perm := `rule priority="1000" port port="443" protocol="tcp" accept` + "\n"
	runtime := perm + `rule priority="1001" port port="9" protocol="tcp" accept` + "\n"
	f := fwdFake(t, runtime, perm, "allow-host-ipv6\n")
	fw := NewFirewalld(f, "1.3.4")
	sush, _, err := fw.Rules()
	if err != nil || len(sush) != 2 || sush[0].Temp || !sush[1].Temp {
		t.Fatalf("rules %+v %v", sush, err)
	}
	p, err := fw.Promote(mustRule(t, "allow in port 9 proto tcp"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{fwPermZone + ` --add-rich-rule rule priority="1001" port port="9" protocol="tcp" accept`}
	if !reflect.DeepEqual(argvs(p), want) {
		t.Fatalf("promote %q", argvs(p))
	}
}

func tempRule(t *testing.T, s string) Rule {
	r := mustRule(t, s)
	r.Temp = true
	return r
}

func TestRunPromotesTempRule(t *testing.T) {
	h := newHarness(t, &fakeBackend{sush: []Rule{tempRule(t, "allow in port 8080")}}, nil)
	if code := h.do(Options{}, "allow in port 8080"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if !reflect.DeepEqual(h.fb.calls, []string{"promote allow in port 8080", "persist"}) {
		t.Fatalf("calls %q", h.fb.calls)
	}
	if !strings.Contains(h.out.String(), "making it permanent: allow in port 8080") {
		t.Fatalf("out %q", h.out.String())
	}
	h = newHarness(t, &fakeBackend{sush: []Rule{tempRule(t, "allow in port 8080")}}, nil)
	h.do(Options{Temp: true}, "allow in port 8080")
	if len(h.fb.calls) != 0 || !strings.Contains(h.out.String(), "already present") {
		t.Fatalf("a --temp repeat changes nothing: %q %q", h.fb.calls, h.out.String())
	}
}

func TestRunAlreadyPresentStillPersists(t *testing.T) {
	h := newHarness(t, &fakeBackend{sush: rules(t, "allow in port 80")}, nil)
	if code := h.do(Options{}, "allow in port 80"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !reflect.DeepEqual(h.fb.calls, []string{"persist"}) {
		t.Fatalf("a repeat retries the save (it may have failed before): %q", h.fb.calls)
	}
}

// A permanent change is judged by the state after a reboot, when rules
// added with --temp are gone.
func TestRunGuardJudgesBootState(t *testing.T) {
	fb := &fakeBackend{sush: []Rule{tempRule(t, "allow in port 22 proto tcp")}}
	h := newHarness(t, fb, map[string]string{"SSH_CONNECTION": sshConn})
	if code := h.do(Options{}, "default deny in"); code != 1 || !strings.Contains(h.err.String(), "lock out") {
		t.Fatalf("exit %d err %q", code, h.err.String())
	}
	h = newHarness(t, &fakeBackend{sush: []Rule{tempRule(t, "allow in from 203.0.113.7 port 22 proto tcp")}}, map[string]string{"SSH_CONNECTION": sshConn})
	if code := h.do(Options{Yes: true}, "default deny in"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if h.fb.calls[0] != "promote allow in from 203.0.113.7 port 22 proto tcp" {
		t.Fatalf("a temp session rule is made permanent: %q", h.fb.calls)
	}
}
