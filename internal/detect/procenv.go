package detect

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ParentEnv looks for key in the starting environment of pid and then of
// each ancestor, up to init. sudo, sudo -i and su - drop variables such as
// SSH_CONNECTION, but the processes that started them (sudo itself, the
// login shell) still carry them. Unreadable processes are skipped; "" means
// not found.
func ParentEnv(procRoot string, pid int, key string) string {
	seen := map[int]bool{}
	for depth := 0; pid > 1 && depth < 64 && !seen[pid]; depth++ {
		seen[pid] = true
		dir := filepath.Join(procRoot, strconv.Itoa(pid))
		if b, err := os.ReadFile(filepath.Join(dir, "environ")); err == nil {
			for _, kv := range strings.Split(string(b), "\x00") {
				if v, ok := strings.CutPrefix(kv, key+"="); ok && v != "" {
					return v
				}
			}
		}
		_, pid = procStatus(filepath.Join(dir, "status"))
	}
	return ""
}

// SSHAncestor reports whether pid or one of its ancestors is an sshd
// session process ("sshd", or "sshd-session" since OpenSSH 9.8). Unlike
// environ, a process's status is readable by everyone, so this works where
// ParentEnv cannot read the processes above sudo.
func SSHAncestor(procRoot string, pid int) bool {
	seen := map[int]bool{}
	for depth := 0; pid > 1 && depth < 64 && !seen[pid]; depth++ {
		seen[pid] = true
		name, ppid := procStatus(filepath.Join(procRoot, strconv.Itoa(pid), "status"))
		if name == "sshd" || name == "sshd-session" {
			return true
		}
		pid = ppid
	}
	return false
}

// procStatus returns the Name and PPid fields of a /proc/<pid>/status file.
func procStatus(path string) (name string, ppid int) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "Name:"); ok {
			name = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(sc.Text(), "PPid:"); ok {
			ppid, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return name, ppid
}
