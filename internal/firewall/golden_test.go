package firewall

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NeoDino7/sush/internal/runner"
)

var update = flag.Bool("update", false, "rewrite golden files under testdata/golden")

// golden compares got with testdata/golden/<name>, or rewrites it with -update.
func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if got != string(want) {
		t.Errorf("%s differs\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

// planText renders a Plan the way sush prints it, warnings last.
func planText(p Plan) string {
	var b strings.Builder
	for _, c := range p.Cmds {
		b.WriteString(c.String() + "\n")
	}
	for _, w := range p.Warnings {
		b.WriteString("# warning: " + w + "\n")
	}
	return b.String()
}

// withObjects appends JSON objects to the nftables array of a fixture.
func withObjects(js string, objs ...string) string {
	js = strings.TrimSpace(js)
	i := strings.LastIndex(js, "]")
	return js[:i] + ", " + strings.Join(objs, ", ") + js[i:]
}

func fakeWith(responses map[string]string) *runner.Fake {
	f := &runner.Fake{Responses: map[string]runner.Response{}}
	for k, v := range responses {
		f.Responses[k] = runner.Response{Out: v}
	}
	return f
}

var errNoFile = errors.New("cat: No such file or directory")
