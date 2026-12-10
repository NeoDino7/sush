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
		pid = parentPID(filepath.Join(dir, "status"))
	}
	return ""
}

func parentPID(statusPath string) int {
	f, err := os.Open(statusPath)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "PPid:"); ok {
			n, _ := strconv.Atoi(strings.TrimSpace(v))
			return n
		}
	}
	return 0
}
