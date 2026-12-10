package detect

import (
	"strings"

	"github.com/NeoDino7/sush/internal/runner"
)

// Facts is what sush learned about the host's firewall tools.
type Facts struct {
	Distro               Distro
	Bins                 map[string]bool
	UFWActive, Firewalld bool
	// FirewalldVersion is the trimmed `firewall-cmd --version` output.
	FirewalldVersion string
	// NftJSON is the raw `nft -j list ruleset` output.
	NftJSON string
	// IptDrops lists iptables binaries whose INPUT or OUTPUT drops traffic.
	IptDrops []string
	// IptSush lists iptables binaries that already have a sush chain.
	IptSush []string
	// Problems holds probes that failed, as "<argv>: <error>".
	Problems []string
}

// Probed are the binaries Gather looks up.
var Probed = []string{"ufw", "firewall-cmd", "nft", "iptables", "ip6tables", "iptables-legacy", "ip6tables-legacy", "iptables-nft", "ip6tables-nft", "netfilter-persistent", "systemctl"}

var iptSuffixed = []string{"iptables-legacy", "ip6tables-legacy", "iptables-nft", "ip6tables-nft"}

// Gather looks up each Probed binary with look and queries the ones that
// exist. Failed queries go to Problems; Gather itself never fails.
func Gather(r runner.Runner, look func(string) bool, osRelease string) Facts {
	f := Facts{Distro: ParseOSRelease(osRelease), Bins: map[string]bool{}}
	for _, b := range Probed {
		f.Bins[b] = look(b)
	}
	query := func(argv ...string) (string, bool) {
		out, err := r.Query(runner.Cmd{Argv: argv})
		if err != nil {
			f.Problems = append(f.Problems, strings.Join(argv, " ")+": "+err.Error())
			return "", false
		}
		return out, true
	}

	if f.Bins["ufw"] {
		if out, ok := query("ufw", "status"); ok {
			f.UFWActive = strings.Contains(out, "Status: active")
		}
	}
	if f.Bins["firewall-cmd"] {
		// A stopped firewalld exits non-zero with "not running": a state, not a problem.
		out, err := r.Query(runner.Cmd{Argv: []string{"firewall-cmd", "--state"}})
		switch {
		case err == nil:
			f.Firewalld = strings.TrimSpace(out) == "running"
		case !strings.Contains(out+err.Error(), "not running"):
			f.Problems = append(f.Problems, "firewall-cmd --state: "+err.Error())
		}
		if out, ok := query("firewall-cmd", "--version"); ok {
			f.FirewalldVersion = strings.TrimSpace(out)
		}
	}
	if f.Bins["nft"] {
		if out, ok := query("nft", "-j", "list", "ruleset"); ok {
			f.NftJSON = out
		}
	}
	for _, bin := range iptVariants(f.Bins) {
		out, ok := query(bin, "-S")
		if !ok {
			continue
		}
		if IptablesDrops(out, "INPUT") || IptablesDrops(out, "OUTPUT") {
			f.IptDrops = append(f.IptDrops, bin)
		}
		if hasSushChain(out) {
			f.IptSush = append(f.IptSush, bin)
		}
	}
	return f
}

// iptVariants returns the suffixed iptables binaries that exist, or plain
// iptables/ip6tables when none do (plain is a link to one of them).
func iptVariants(bins map[string]bool) []string {
	var out []string
	for _, b := range iptSuffixed {
		if bins[b] {
			out = append(out, b)
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, b := range []string{"iptables", "ip6tables"} {
		if bins[b] {
			out = append(out, b)
		}
	}
	return out
}

// IptablesDrops reports whether chain filters in `iptables -S` output: its
// policy is DROP, or its last rule with a target is a catch-all DROP or
// REJECT. Chains that only drop specific traffic (fail2ban, manual bans)
// are blocklists, not the firewall.
func IptablesDrops(save, chain string) bool {
	last := ""
	for _, line := range strings.Split(save, "\n") {
		w := strings.Fields(line)
		if len(w) < 3 || w[1] != chain {
			continue
		}
		switch {
		case w[0] == "-P" && w[2] == "DROP":
			return true
		case w[0] == "-A" && strings.Contains(" "+line+" ", " -j "):
			last = line
		}
	}
	return last != "" && IptCatchAll(last)
}

// IptCatchAll reports whether an `-A` line drops or rejects everything that
// reaches it: besides the verdict only comment, limit and pkttype options.
func IptCatchAll(line string) bool {
	w := strings.Fields(line)
	if len(w) < 4 || w[0] != "-A" {
		return false
	}
	verdict := ""
	for i := 2; i < len(w); i++ {
		switch w[i] {
		case "-j":
			if i+1 >= len(w) {
				return false
			}
			verdict = w[i+1]
			i++
		case "--reject-with", "--limit", "--limit-burst", "--pkt-type":
			i++
		case "--comment":
			// skip a possibly quoted comment
			if i+1 < len(w) && strings.HasPrefix(w[i+1], `"`) {
				for i++; i < len(w) && !(strings.HasSuffix(w[i], `"`) && !strings.HasSuffix(w[i], `\"`)); i++ {
				}
			} else {
				i++
			}
		case "-m":
			if i+1 >= len(w) {
				return false
			}
			switch w[i+1] {
			case "comment", "limit", "pkttype":
			default:
				return false
			}
			i++
		default:
			return false
		}
	}
	return verdict == "DROP" || verdict == "REJECT"
}

func hasSushChain(save string) bool {
	for _, line := range strings.Split(save, "\n") {
		w := strings.Fields(line)
		if len(w) == 2 && w[0] == "-N" && (w[1] == "SUSH-INPUT" || w[1] == "SUSH-OUTPUT") {
			return true
		}
	}
	return false
}
