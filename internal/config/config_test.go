package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigLoad(t *testing.T) {
	c, warns, err := Load(filepath.Join(t.TempDir(), "missing"))
	if err != nil || c.Backend != "auto" || len(warns) != 0 {
		t.Fatalf("missing: %+v %v %v", c, warns, err)
	}
	for content, want := range map[string]string{
		"backend = ask\n# c\n":         "ask",
		"backend=nft":                  "nft",
		"\n  backend =  firewalld  \n": "firewalld",
		"# only a comment\n":           "auto",
	} {
		c, _, err := Load(write(t, content))
		if err != nil || c.Backend != want {
			t.Errorf("%q: got %+v, %v; want %s", content, c, err, want)
		}
	}
	_, _, err = Load(write(t, "backend = pf\n"))
	if err == nil || !strings.Contains(err.Error(), "auto, ask, ufw, firewalld, nft, iptables") {
		t.Errorf("bad value: %v", err)
	}
	_, warns, err = Load(write(t, "color = red\n"))
	if err != nil || len(warns) != 1 || !strings.Contains(warns[0], `unknown key "color"`) {
		t.Errorf("unknown key: %q %v", warns, err)
	}
	if _, _, err := Load(write(t, "backend\n")); err == nil || !strings.Contains(err.Error(), "key = value") {
		t.Errorf("malformed: %v", err)
	}
}
