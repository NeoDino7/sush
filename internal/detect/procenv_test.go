package detect

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// fakeProc writes /proc/<pid>/status and environ for a chain of processes.
func fakeProc(t *testing.T, procs map[int]struct {
	ppid int
	env  string
}) string {
	t.Helper()
	root := t.TempDir()
	for pid, p := range procs {
		dir := filepath.Join(root, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		status := "Name:\tx\nState:\tS (sleeping)\nPPid:\t" + strconv.Itoa(p.ppid) + "\n"
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "environ"), []byte(p.env), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestParentEnvFindsSSHConnectionAboveSudo(t *testing.T) {
	type p = struct {
		ppid int
		env  string
	}
	// sshd(100) -> bash(200, has it) -> sudo(300, has it) -> bash -l(400, reset) -> sush(500)
	root := fakeProc(t, map[int]p{
		100: {1, "PATH=/usr/sbin\x00"},
		200: {100, "HOME=/home/a\x00SSH_CONNECTION=203.0.113.7 50000 192.0.2.10 22\x00"},
		300: {200, "SSH_CONNECTION=203.0.113.7 50000 192.0.2.10 22\x00USER=a\x00"},
		400: {300, "HOME=/root\x00USER=root\x00"},
		500: {400, "HOME=/root\x00"},
	})
	if got := ParentEnv(root, 500, "SSH_CONNECTION"); got != "203.0.113.7 50000 192.0.2.10 22" {
		t.Fatalf("got %q", got)
	}
	if got := ParentEnv(root, 500, "NOPE"); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestParentEnvStopsOnLoopsAndMissingProcs(t *testing.T) {
	type p = struct {
		ppid int
		env  string
	}
	root := fakeProc(t, map[int]p{10: {11, ""}, 11: {10, ""}, 20: {999, ""}})
	if got := ParentEnv(root, 10, "SSH_CONNECTION"); got != "" {
		t.Fatalf("loop: got %q", got)
	}
	if got := ParentEnv(root, 20, "SSH_CONNECTION"); got != "" {
		t.Fatalf("missing parent: got %q", got)
	}
}

// When root cannot read the environment of the processes above it (no
// CAP_SYS_PTRACE, e.g. sudo in a container running sshd), an sshd process
// among the ancestors still shows that this is an SSH session. Process
// names in /proc/<pid>/status are readable by anyone.
func TestSSHAncestor(t *testing.T) {
	root := t.TempDir()
	proc := func(pid, ppid int, name string) {
		dir := filepath.Join(root, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		status := "Name:\t" + name + "\nState:\tS (sleeping)\nPPid:\t" + strconv.Itoa(ppid) + "\n"
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// OpenSSH 9.8+: sshd-session(100) -> bash(200) -> sudo(300) -> sush(400)
	proc(100, 1, "sshd-session")
	proc(200, 100, "bash")
	proc(300, 200, "sudo")
	proc(400, 300, "sush")
	// older OpenSSH: sshd(50) -> bash(60)
	proc(50, 1, "sshd")
	proc(60, 50, "bash")
	// cron(80) -> sush(90)
	proc(80, 1, "cron")
	proc(90, 80, "sush")
	if !SSHAncestor(root, 400) || !SSHAncestor(root, 60) {
		t.Fatal("sshd ancestor not found")
	}
	if SSHAncestor(root, 90) || SSHAncestor(root, 12345) {
		t.Fatal("no sshd above cron or a missing process")
	}
}
