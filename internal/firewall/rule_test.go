package firewall

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func mustRule(t *testing.T, s string) Rule {
	t.Helper()
	r, err := ParseRule(strings.Fields(s))
	if err != nil {
		t.Fatalf("ParseRule(%q): %v", s, err)
	}
	return r
}

var validRules = []struct {
	words  string
	canon  string
	l4     []string
	family Family
}{
	{"allow input from 1.1.1.1 port 53", "allow in from 1.1.1.1 port 53", []string{"tcp", "udp"}, IPv4},
	{"deny from 10.0.0.5/8", "deny in from 10.0.0.0/8", nil, IPv4},
	{"reject out to 2001:db8::1 port 80,443,8000-8100 proto tcp", "reject out to 2001:db8::1 port 80,443,8000-8100 proto tcp", []string{"tcp"}, IPv6},
	{"allow incoming port 8000:8100 proto udp", "allow in port 8000-8100 proto udp", []string{"udp"}, AnyFamily},
	{"allow in proto tcp", "allow in proto tcp", []string{"tcp"}, AnyFamily},
	{"allow from any to any", "allow in", nil, AnyFamily},
	{"deny outgoing to 192.0.2.0/24 proto any", "deny out to 192.0.2.0/24", nil, IPv4},
	{"allow port 22 from 203.0.113.7 proto tcp in", "allow in from 203.0.113.7 port 22 proto tcp", []string{"tcp"}, IPv4},
	{"allow port 443,8000-8100,80,443", "allow in port 80,443,8000-8100", []string{"tcp", "udp"}, AnyFamily},
}

func TestParseRule(t *testing.T) {
	for _, tc := range validRules {
		r := mustRule(t, tc.words)
		if got := r.String(); got != tc.canon {
			t.Errorf("%q: String() = %q, want %q", tc.words, got, tc.canon)
		}
		if got := r.L4(); !reflect.DeepEqual(got, tc.l4) {
			t.Errorf("%q: L4() = %v, want %v", tc.words, got, tc.l4)
		}
		if got := r.Family(); got != tc.family {
			t.Errorf("%q: Family() = %v, want %v", tc.words, got, tc.family)
		}
	}
}

func seq(n int, f func(i int) string) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = f(i)
	}
	return strings.Join(parts, ",")
}

func TestParseRuleErrors(t *testing.T) {
	sixteen := seq(16, func(i int) string { return strconv.Itoa(i + 1) })
	eightRanges := seq(8, func(i int) string { return strconv.Itoa(2*i+1) + "-" + strconv.Itoa(2*i+2) })
	fifteen := seq(15, func(i int) string { return strconv.Itoa(i + 1) })
	if _, err := ParseRule([]string{"allow", "port", fifteen}); err != nil {
		t.Fatalf("15 entries must be accepted: %v", err)
	}
	cases := []struct{ words, want string }{
		{"allow from 1.1.1.1 to ::1", "same IP family"},
		{"allow port 0", "port"},
		{"allow port 70000", "port"},
		{"allow port 9-3", "range"},
		{"allow port " + sixteen, "at most 15"},
		{"allow port " + eightRanges, "at most 15"},
		{"allow on eth0", "interface"},
		{"allow from", "missing value"},
		{"allow in out", "direction given twice"},
		{"permit", "allow, deny or reject"},
		{"allow port ssh", "number"},
		{"allow from 1.1.1.1 from 2.2.2.2", "given twice"},
		{"allow from 1.1.1.300", "address"},
		{"allow proto icmp", "tcp, udp or any"},
		{"allow frobnicate", "frobnicate"},
		{"", "allow, deny or reject"},
	}
	for _, tc := range cases {
		_, err := ParseRule(strings.Fields(tc.words))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: error = %v, want it to contain %q", tc.words, err, tc.want)
		}
	}
}

func TestRuleRoundTrip(t *testing.T) {
	for _, tc := range validRules {
		r := mustRule(t, tc.words)
		again := mustRule(t, r.String())
		if !reflect.DeepEqual(r, again) {
			t.Errorf("%q: round trip %#v != %#v", tc.words, again, r)
		}
	}
}

func TestCovers(t *testing.T) {
	cases := []struct {
		r, o string
		want bool
	}{
		{"allow in from 10.0.0.0/8", "deny in from 10.0.0.5 port 22", true},
		{"allow in port 80", "allow in port 80 proto tcp", true},
		{"allow in port 80 proto tcp", "allow in port 80", false},
		{"allow in port 80,443", "deny in port 443", true},
		{"allow in port 8000-8100", "deny in port 8050", true},
		{"allow in port 80", "allow out port 80", false},
		{"allow in port 80", "deny in from 5.5.5.5 port 80", true},
		{"allow in from 5.5.5.5", "deny in", false},
		{"allow in port 80", "deny in", false},
		{"allow in port 80", "deny in proto tcp", false},
		{"allow in", "deny in to 2001:db8::1 port 9 proto udp", true},
		{"allow in port 1-10,11-20", "deny in port 5-15", true},
		{"allow in port 1-10,12-20", "deny in port 5-15", false},
		{"allow in from 10.0.0.0/8", "deny in from 10.0.0.0/7", false},
		{"allow in from 10.0.0.0/8", "deny in from 2001:db8::/32", false},
	}
	for _, tc := range cases {
		if got := mustRule(t, tc.r).Covers(mustRule(t, tc.o)); got != tc.want {
			t.Errorf("%q covers %q = %v, want %v", tc.r, tc.o, got, tc.want)
		}
	}
}
