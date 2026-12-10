// Package config reads /etc/sush/config: `key = value` lines, # comments.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// Config holds sush's settings.
type Config struct {
	// Backend is the firewall backend knob: auto, ask, or a backend name.
	Backend string
}

// BackendValues are the accepted values of `backend`.
var BackendValues = []string{"auto", "ask", "ufw", "firewalld", "nft", "iptables"}

// DefaultPath is where Load looks when SUSH_CONFIG is unset.
const DefaultPath = "/etc/sush/config"

// Load reads the config file. A missing file gives the defaults; unknown
// keys come back as warnings, bad values as an error.
func Load(path string) (Config, []string, error) {
	c := Config{Backend: "auto"}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil, nil
	}
	if err != nil {
		return c, nil, err
	}
	defer f.Close()
	var warns []string
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return c, warns, fmt.Errorf("%s:%d: expected key = value, got %q", path, n, line)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "backend":
			if !valid(v) {
				return c, warns, fmt.Errorf("%s:%d: backend %q is not one of %s", path, n, v, strings.Join(BackendValues, ", "))
			}
			c.Backend = v
		default:
			warns = append(warns, fmt.Sprintf("%s:%d: unknown key %q", path, n, k))
		}
	}
	return c, warns, sc.Err()
}

func valid(v string) bool {
	for _, b := range BackendValues {
		if v == b {
			return true
		}
	}
	return false
}
