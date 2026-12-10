package firewall

import (
	"net/netip"
	"testing"
)

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestSessionFromEnv(t *testing.T) {
	s, ok := SessionFromEnv(envOf(map[string]string{"SSH_CONNECTION": "203.0.113.7 51234 192.0.2.10 22"}))
	if !ok {
		t.Fatal("expected a session")
	}
	if s.Client != netip.MustParseAddr("203.0.113.7") || s.Server != netip.MustParseAddr("192.0.2.10") || s.Port != 22 {
		t.Fatalf("got %+v", s)
	}
	for _, v := range []string{"", "garbage", "1.2.3.4 1 5.6.7.8 notaport", "1.2.3.4 1 5.6.7.8"} {
		if _, ok := SessionFromEnv(envOf(map[string]string{"SSH_CONNECTION": v})); ok {
			t.Errorf("%q: expected no session", v)
		}
	}
	// IPv4-mapped clients are seen by netfilter as plain IPv4.
	s, ok = SessionFromEnv(envOf(map[string]string{"SSH_CONNECTION": "::ffff:203.0.113.7 5 ::ffff:192.0.2.10 2222"}))
	if !ok || s.Client != netip.MustParseAddr("203.0.113.7") || s.Port != 2222 {
		t.Fatalf("mapped: got %+v, %v", s, ok)
	}
}

func rules(t *testing.T, ss ...string) []Rule {
	t.Helper()
	var out []Rule
	for _, s := range ss {
		out = append(out, mustRule(t, s))
	}
	return out
}

func TestSimulate(t *testing.T) {
	sess := func(client string) Session {
		return Session{Client: netip.MustParseAddr(client), Server: netip.MustParseAddr("192.0.2.10"), Port: 22}
	}
	two := rules(t, "deny in from 10.0.0.0/8", "allow in port 22 proto tcp")
	cases := []struct {
		name     string
		rules    []Rule
		def      Policy
		defKnown bool
		client   string
		want     Verdict
	}{
		{"first match deny", two, PolicyDeny, true, "10.0.0.5", Dropped},
		{"later allow", two, PolicyDeny, true, "203.0.113.7", Allowed},
		{"no rules deny", nil, PolicyDeny, true, "203.0.113.7", Dropped},
		{"no rules allow", nil, PolicyAllow, true, "203.0.113.7", Allowed},
		{"unknown default", nil, PolicyAllow, false, "203.0.113.7", Unknown},
		{"udp does not match ssh", rules(t, "allow in port 22 proto udp"), PolicyDeny, true, "203.0.113.7", Dropped},
		{"other server address", rules(t, "allow in to 192.0.2.99 port 22"), PolicyDeny, true, "203.0.113.7", Dropped},
		{"out rules ignored", rules(t, "allow out port 22"), PolicyDeny, true, "203.0.113.7", Dropped},
		{"v6 rule ignored for v4 client", rules(t, "allow in from 2001:db8::/32"), PolicyDeny, true, "203.0.113.7", Dropped},
		{"reject drops", rules(t, "reject in from 203.0.113.0/24"), PolicyAllow, true, "203.0.113.7", Dropped},
	}
	for _, tc := range cases {
		if got := Simulate(tc.rules, tc.def, tc.defKnown, sess(tc.client)); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSessionRule(t *testing.T) {
	s := Session{Client: netip.MustParseAddr("203.0.113.7"), Server: netip.MustParseAddr("192.0.2.10"), Port: 22}
	if got := SessionRule(s).String(); got != "allow in from 203.0.113.7 port 22 proto tcp" {
		t.Fatalf("got %q", got)
	}
	if Simulate([]Rule{SessionRule(s)}, PolicyDeny, true, s) != Allowed {
		t.Fatal("the session rule must admit the session")
	}
}

func TestShadowing(t *testing.T) {
	earlier := rules(t, "allow in port 80")
	got, ok := Shadowing(earlier, mustRule(t, "deny in from 5.5.5.5 port 80"))
	if !ok || got.String() != "allow in port 80" {
		t.Fatalf("got %v, %v", got, ok)
	}
	if _, ok := Shadowing(earlier, mustRule(t, "deny in port 81")); ok {
		t.Fatal("port 81 is not shadowed")
	}
}
