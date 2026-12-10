package firewall

import (
	"strings"
	"testing"

	"github.com/NeoDino7/sush/internal/detect"
	"github.com/NeoDino7/sush/internal/runner"
)

func argvs(p Plan) []string {
	var out []string
	for _, c := range p.Cmds {
		out = append(out, strings.Join(c.Argv, " "))
	}
	return out
}

func TestNftPersistDebian(t *testing.T) {
	f := fakeWith(map[string]string{
		nftList:                       nftFixture(t, "sush-own"),
		"nft -s list table inet sush": "table inet sush {\n}\n",
		"cat /etc/nftables.conf":      "#!/usr/sbin/nft -f\nflush ruleset\n",
	})
	p, err := NewNft(f, detect.Debian, true).Persist()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"mkdir -p /etc/sush", "tee /etc/sush/sush.nft", "tee -a /etc/nftables.conf", "systemctl enable nftables"}
	if got := argvs(p); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", got)
	}
	snap := p.Cmds[1].Stdin
	if !strings.HasPrefix(snap, "#!/usr/sbin/nft -f\n") || !strings.Contains(snap, "table inet sush\ndelete table inet sush\ntable inet sush {") {
		t.Fatalf("snapshot:\n%s", snap)
	}
	if !strings.Contains(p.Cmds[2].Stdin, `include "/etc/sush/sush.nft"`) {
		t.Fatalf("include stdin %q", p.Cmds[2].Stdin)
	}
	if !p.Cmds[3].Optional || p.Cmds[0].Optional {
		t.Fatal("only systemctl enable is optional")
	}
}

func TestNftPersistIncludeIdempotent(t *testing.T) {
	f := fakeWith(map[string]string{
		nftList:                       nftFixture(t, "sush-own"),
		"nft -s list table inet sush": "table inet sush {\n}\n",
		"cat /etc/nftables.conf":      "flush ruleset\n\n# added by sush\ninclude \"/etc/sush/sush.nft\"\n",
	})
	p, err := NewNft(f, detect.Debian, false).Persist()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range argvs(p) {
		if strings.HasPrefix(a, "tee -a") || strings.HasPrefix(a, "cp") || strings.HasPrefix(a, "systemctl") {
			t.Fatalf("unexpected %q in %q", a, argvs(p))
		}
	}
}

func TestNftPersistRHELPath(t *testing.T) {
	f := fakeWith(map[string]string{
		nftList:                            nftFixture(t, "sush-own"),
		"nft -s list table inet sush":      "table inet sush {\n}\n",
		"cat /etc/sysconfig/nftables.conf": "",
	})
	p, err := NewNft(f, detect.RHEL, true).Persist()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(argvs(p), "|"), "tee -a /etc/sysconfig/nftables.conf") {
		t.Fatalf("got %q", argvs(p))
	}
}

func TestNftPersistHostTable(t *testing.T) {
	js := withObjects(nftFixture(t, "arch-stock"), `{"chain": {"family": "inet", "table": "filter", "name": "sush_in", "handle": 40}}`)
	f := fakeWith(map[string]string{
		nftList:                         js,
		"nft -s list table inet filter": "table inet filter {\n}\n",
		"cat /etc/nftables.conf":        "",
	})
	p, err := NewNft(f, detect.Arch, true).Persist()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.Cmds[1].Stdin, "delete table inet filter") || strings.Contains(p.Cmds[1].Stdin, "inet sush") {
		t.Fatalf("snapshot:\n%s", p.Cmds[1].Stdin)
	}
}

func TestNftPersistMissingConfStillAppends(t *testing.T) {
	f := fakeWith(map[string]string{
		nftList:                       nftFixture(t, "sush-own"),
		"nft -s list table inet sush": "table inet sush {\n}\n",
	})
	f.Responses["cat /etc/nftables.conf"] = runner.Response{Err: errNoFile}
	p, err := NewNft(f, detect.Debian, true).Persist()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(argvs(p), "|"), "tee -a /etc/nftables.conf") {
		t.Fatalf("got %q", argvs(p))
	}
}

func TestNftPersistUnknownDistro(t *testing.T) {
	p, err := NewNft(fakeWith(map[string]string{nftList: nftFixture(t, "sush-own")}), detect.Unknown, true).Persist()
	if err != nil || len(p.Cmds) != 0 || !strings.Contains(strings.Join(p.Warnings, ""), "will not survive a reboot") {
		t.Fatalf("got %+v, %v", p, err)
	}
}

func TestNftPersistEnablesServiceOnlyWhenNeeded(t *testing.T) {
	f := fakeWith(map[string]string{
		nftList:                         nftFixture(t, "sush-own"),
		"nft -s list table inet sush":   "table inet sush {\n}\n",
		"cat /etc/nftables.conf":        "include \"/etc/sush/sush.nft\"\n",
		"systemctl is-enabled nftables": "disabled\n",
	})
	p, err := NewNft(f, detect.Debian, true).Persist()
	if err != nil {
		t.Fatal(err)
	}
	if got := argvs(p); got[len(got)-1] != "systemctl enable nftables" {
		t.Fatalf("a disabled service must be enabled even when the include exists: %q", got)
	}
	f.Responses["systemctl is-enabled nftables"] = runner.Response{Out: "enabled\n"}
	p, _ = NewNft(f, detect.Debian, true).Persist()
	if got := argvs(p); strings.Contains(strings.Join(got, "|"), "systemctl") {
		t.Fatalf("already enabled: %q", got)
	}
}

// In a host table, sush saves the whole table: the snapshot, loaded last,
// replaces that table as written in nftables.conf. Say so the first time.
func TestNftPersistWarnsWhenHostTableFirstSaved(t *testing.T) {
	js := withObjects(nftFixture(t, "arch-stock"), `{"chain": {"family": "inet", "table": "filter", "name": "sush_in", "handle": 40}}`)
	responses := map[string]string{
		nftList:                         js,
		"nft -s list table inet filter": "table inet filter {\n}\n",
		"cat /etc/nftables.conf":        "destroy table inet filter\ntable inet filter {\n}\n",
	}
	p, err := NewNft(fakeWith(responses), detect.Arch, false).Persist()
	if err != nil {
		t.Fatal(err)
	}
	want := "/etc/sush/sush.nft now holds the whole table inet filter and /etc/nftables.conf loads it last"
	if !strings.Contains(strings.Join(p.Warnings, "\n"), want) {
		t.Fatalf("warnings %q", p.Warnings)
	}

	responses["cat /etc/sush/sush.nft"] = "table inet filter\ndelete table inet filter\ntable inet filter {\n}\n"
	p, _ = NewNft(fakeWith(responses), detect.Arch, false).Persist()
	if len(p.Warnings) != 0 {
		t.Fatalf("already saved before: %q", p.Warnings)
	}

	p, _ = NewNft(fakeWith(map[string]string{
		nftList:                       nftFixture(t, "sush-own"),
		"nft -s list table inet sush": "table inet sush {\n}\n",
	}), detect.Debian, false).Persist()
	if len(p.Warnings) != 0 {
		t.Fatalf("sush's own table replaces nothing of the user's: %q", p.Warnings)
	}
}
