package runner

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func assertEq(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestCmdString(t *testing.T) {
	c := Cmd{Argv: []string{"ufw", "allow", "comment", "sush: allow in port 80"}}
	assertEq(t, c.String(), "ufw allow comment 'sush: allow in port 80'")
	c = Cmd{Argv: []string{"nft", "-f", "-"}, Stdin: "add table inet sush"}
	assertEq(t, c.String(), "nft -f - <<'EOF'\nadd table inet sush\nEOF")
	c = Cmd{Argv: []string{"nft", "add", "rule", "inet", "sush", "sush_in", "meta", "l4proto", "{", "tcp,", "udp", "}"}}
	assertEq(t, c.String(), "nft add rule inet sush sush_in meta l4proto '{' tcp, udp '}'")
	c = Cmd{Argv: []string{"echo", "it's"}}
	assertEq(t, c.String(), `echo 'it'\''s'`)
}

func TestExecDryRunPrintsAndSkips(t *testing.T) {
	var buf bytes.Buffer
	e := Exec{DryRun: true, Out: &buf}
	if err := e.Apply(Cmd{Argv: []string{"false"}}); err != nil {
		t.Fatalf("dry run apply returned %v", err)
	}
	assertEq(t, buf.String(), "> false\n")
}

func TestExecSudoPrefix(t *testing.T) {
	var buf bytes.Buffer
	e := Exec{DryRun: true, Sudo: true, Out: &buf}
	if err := e.Apply(Cmd{Argv: []string{"nft", "list", "ruleset"}}); err != nil {
		t.Fatal(err)
	}
	assertEq(t, buf.String(), "> sudo nft list ruleset\n")
}

func TestExecApplyError(t *testing.T) {
	var buf bytes.Buffer
	e := Exec{Out: &buf}
	err := e.Apply(Cmd{Argv: []string{"sh", "-c", "echo boom >&2; exit 3"}})
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("want error containing boom, got %v", err)
	}
}

func TestExecApplyStdin(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "f")
	e := Exec{Out: &bytes.Buffer{}}
	if err := e.Apply(Cmd{Argv: []string{"tee", out}, Stdin: "hello\n"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	assertEq(t, string(b), "hello\n")
}

func TestExecQueryRunsInDryRun(t *testing.T) {
	e := Exec{DryRun: true, Out: &bytes.Buffer{}}
	out, err := e.Query(Cmd{Argv: []string{"echo", "hi"}})
	if err != nil {
		t.Fatal(err)
	}
	assertEq(t, out, "hi\n")
}

func TestExecQueryErrorHasStderr(t *testing.T) {
	e := Exec{Out: &bytes.Buffer{}}
	_, err := e.Query(Cmd{Argv: []string{"sh", "-c", "echo nope >&2; exit 1"}})
	if err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("want error containing nope, got %v", err)
	}
}

func TestLookBinFallsBackToSbin(t *testing.T) {
	t.Setenv("PATH", "")
	dir := t.TempDir()
	p := filepath.Join(dir, "fakefw")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, ok := lookBin("fakefw", []string{dir})
	if !ok || got != p {
		t.Fatalf("lookBin = %q, %v; want %q, true", got, ok, p)
	}
	if _, ok := lookBin("nope", []string{dir}); ok {
		t.Fatal("lookBin found a missing binary")
	}
	// a non-executable file does not count
	if err := os.WriteFile(filepath.Join(dir, "plain"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := lookBin("plain", []string{dir}); ok {
		t.Fatal("lookBin accepted a non-executable file")
	}
}

func TestFakeRecords(t *testing.T) {
	f := &Fake{Responses: map[string]Response{
		"nft list ruleset": {Out: "table inet x {}\n"},
		"ufw status":       {Err: errors.New("denied")},
	}}
	out, err := f.Query(Cmd{Argv: []string{"nft", "list", "ruleset"}})
	if err != nil || out != "table inet x {}\n" {
		t.Fatalf("Query = %q, %v", out, err)
	}
	if _, err := f.Query(Cmd{Argv: []string{"ufw", "status"}}); err == nil || err.Error() != "denied" {
		t.Fatalf("want denied, got %v", err)
	}
	if _, err := f.Query(Cmd{Argv: []string{"nope"}}); err == nil || !strings.Contains(err.Error(), `no response for "nope"`) {
		t.Fatalf("unknown key: got %v", err)
	}
	if err := f.Apply(Cmd{Argv: []string{"echo", "x"}}); err != nil {
		t.Fatal(err)
	}
	f.FailApply = map[string]error{"false": errors.New("bad")}
	if err := f.Apply(Cmd{Argv: []string{"false"}}); err == nil {
		t.Fatal("FailApply not honored")
	}
	if len(f.Queried) != 3 || len(f.Applied) != 2 {
		t.Fatalf("Queried=%d Applied=%d", len(f.Queried), len(f.Applied))
	}
}
