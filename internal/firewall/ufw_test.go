package firewall

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func ufwFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "ufw", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const ufwEmpty = "Added user rules (see 'ufw status' for running firewall):\n(None)\n"

func newUFW(t *testing.T, showAdded string, active bool) *UFW {
	t.Helper()
	return NewUFW(fakeWith(map[string]string{
		"ufw show added":     showAdded,
		"ufw status verbose": ufwFixture(t, "status-verbose.txt"),
	}), active)
}

func TestUFWAdd(t *testing.T) {
	var b strings.Builder
	for _, s := range []string{
		"allow in from 1.1.1.1 port 53",
		"deny out to 10.0.0.0/8 port 80,443",
		"reject in proto tcp",
		"allow in port 8000-8100",
		"deny in from 2001:db8::/32 port 22 proto tcp",
	} {
		p, err := newUFW(t, ufwEmpty, true).Add(mustRule(t, s), false)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		b.WriteString("# " + s + "\n" + planText(p))
	}
	golden(t, "ufw/add.txt", b.String())
	text := b.String()
	for _, want := range []string{
		"ufw allow in from 1.1.1.1 to any port 53 comment 'sush: allow in from 1.1.1.1 port 53'",
		"ufw deny out proto tcp from any to 10.0.0.0/8 port 80,443 comment",
		"ufw deny out proto udp from any to 10.0.0.0/8 port 80,443 comment",
		"ufw reject in proto tcp from any to any comment 'sush: reject in proto tcp'",
		"ufw allow in proto tcp from any to any port 8000:8100 comment",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestUFWTempRefused(t *testing.T) {
	u := newUFW(t, ufwEmpty, true)
	r := mustRule(t, "allow in port 80")
	_, e1 := u.Add(r, true)
	_, e2 := u.Delete(r, true)
	_, e3 := u.SetDefault(PolicyDeny, In, true)
	for _, err := range []error{e1, e2, e3} {
		if err == nil || !strings.Contains(err.Error(), "runtime-only") {
			t.Fatalf("got %v", err)
		}
	}
}

func canons(rs []Rule) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.String())
	}
	return out
}

func TestUFWRules(t *testing.T) {
	sush, foreign, err := newUFW(t, ufwFixture(t, "show-added.txt"), true).Rules()
	if err != nil {
		t.Fatal(err)
	}
	wantSush := []string{
		"allow in from 1.1.1.1 port 53",
		"deny out to 10.0.0.0/8 port 80,443 proto tcp",
		"reject in proto tcp",
		"deny out to 10.0.0.0/8 port 25,587",
		"deny in port 23",
	}
	wantForeign := []string{
		"allow in port 8000-8100 proto udp",
		"allow in port 80",
		"allow in port 22 proto tcp",
		"allow in from 1.2.3.4",
		"allow in port 53,80 proto udp",
		"deny out port 25",
		"allow in from 10.0.0.0/8 port 22 proto tcp",
		"allow in port 3000-3010 proto tcp",
		"allow in port 4444 proto tcp",
		"allow in from 2001:db8::/32 port 22 proto tcp",
	}
	if got := canons(sush); !reflect.DeepEqual(got, wantSush) {
		t.Errorf("sush\n got %q\nwant %q", got, wantSush)
	}
	if got := canons(foreign); !reflect.DeepEqual(got, wantForeign) {
		t.Errorf("foreign\n got %q\nwant %q", got, wantForeign)
	}
}

func TestUFWToWords(t *testing.T) {
	cases := []struct {
		line string
		want string // "" means rejected
	}{
		{"ufw allow 80", "allow in port 80"},
		{"ufw deny out 25/udp", "deny out port 25 proto udp"},
		{"ufw allow 53,80/udp", "allow in port 53,80 proto udp"},
		{"ufw reject to any proto tcp", "reject in to any proto tcp"},
		{"ufw allow from 1.2.3.4 port 53", ""},
		{"ufw allow OpenSSH", ""},
		{"ufw limit 2222/tcp", ""},
		{"ufw allow log from 5.5.5.5", ""},
		{"ufw allow log-all from 6.6.6.6 to any port 22 proto tcp", ""},
		{"ufw allow in on eth0 to any port 25 proto tcp", ""},
		{"ufw route allow in on eth0 out on eth1", ""},
		{"ufw allow from 1.2.3.4 to any app OpenSSH", ""},
		{"ufw allow 4444/tcp comment 'my note'", "allow in port 4444 proto tcp"},
	}
	for _, tc := range cases {
		words, ok := ufwToWords(tc.line)
		got := ""
		if ok {
			got = strings.Join(words, " ")
		}
		if got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.line, got, tc.want)
		}
	}
}

func TestUFWDefault(t *testing.T) {
	if p, err := newUFW(t, ufwEmpty, false).Default(In); err != nil || p != PolicyAllow {
		t.Fatalf("inactive: %v %v", p, err)
	}
	u := newUFW(t, ufwEmpty, true)
	in, err1 := u.Default(In)
	out, err2 := u.Default(Out)
	if err1 != nil || err2 != nil || in != PolicyDeny || out != PolicyAllow {
		t.Fatalf("in %v out %v (%v %v)", in, out, err1, err2)
	}
}

func TestUFWSetDefaultEnables(t *testing.T) {
	p, err := newUFW(t, ufwEmpty, false).SetDefault(PolicyDeny, In, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := argvs(p); !reflect.DeepEqual(got, []string{"ufw default deny incoming", "ufw --force enable"}) {
		t.Fatalf("got %q", got)
	}
	p, _ = newUFW(t, ufwEmpty, true).SetDefault(PolicyAllow, Out, false)
	if got := argvs(p); !reflect.DeepEqual(got, []string{"ufw default allow outgoing"}) {
		t.Fatalf("got %q", got)
	}
}

func TestUFWDelete(t *testing.T) {
	u := newUFW(t, ufwFixture(t, "show-added.txt"), true)
	p, err := u.Delete(mustRule(t, "allow in from 1.1.1.1 port 53"), false)
	if err != nil {
		t.Fatal(err)
	}
	if got := argvs(p); !reflect.DeepEqual(got, []string{"ufw delete allow in from 1.1.1.1 to any port 53"}) {
		t.Fatalf("got %q", got)
	}
	p, _ = u.Delete(mustRule(t, "deny out to 10.0.0.0/8 port 25,587"), false)
	if len(p.Cmds) != 2 {
		t.Fatalf("split rule needs two deletes: %q", argvs(p))
	}
	if _, err := u.Delete(mustRule(t, "allow in port 80"), false); err == nil || !strings.Contains(err.Error(), "no sush rule") {
		t.Fatalf("a foreign rule is not deletable through sush: %v", err)
	}
}

func TestUFWAddRefusesTakeover(t *testing.T) {
	show := ufwEmpty[:strings.Index(ufwEmpty, "(None)")] + "ufw allow 80,443/tcp\n"
	_, err := newUFW(t, show, true).Add(mustRule(t, "allow in port 80,443"), false)
	if err == nil || !strings.Contains(err.Error(), "not managed by sush") {
		t.Fatalf("got %v", err)
	}
}

func TestUFWAddInactiveWarns(t *testing.T) {
	p, err := newUFW(t, ufwEmpty, false).Add(mustRule(t, "allow in port 80"), false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(p.Warnings, "\n"), "inactive") {
		t.Fatalf("warnings %q", p.Warnings)
	}
}
