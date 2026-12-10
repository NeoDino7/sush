package firewall

import (
	"errors"
	"fmt"
	"strings"

	"github.com/NeoDino7/sush/internal/detect"
	"github.com/NeoDino7/sush/internal/runner"
)

// Candidate is a backend sush could use, with its state on this host.
type Candidate struct{ Name, State string }

// Choice is the selected backend and why.
type Choice struct {
	Name, Why string
	Warnings  []string
}

var iptBins = []string{"iptables", "ip6tables", "iptables-nft", "ip6tables-nft", "iptables-legacy", "ip6tables-legacy"}

func hasIptables(f detect.Facts) bool {
	for _, b := range iptBins {
		if f.Bins[b] {
			return true
		}
	}
	return false
}

// iptVariant names the iptables family of a binary: iptables-legacy,
// iptables-nft or plain iptables (ip6 twins count as the same family).
func iptVariant(bin string) string {
	return "iptables" + strings.TrimPrefix(strings.TrimPrefix(bin, "ip6tables"), "iptables")
}

func uniqueVariants(bins []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, b := range bins {
		if v := iptVariant(b); !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// sushTables lists the nft tables holding sush chains.
func sushTables(rs NftRuleset) []string {
	var out []string
	seen := map[string]bool{}
	for _, c := range rs.Chains {
		key := c.Family + " " + c.Table
		if (key == "inet sush" || c.Name == "sush_in" || c.Name == "sush_out") && !rs.IptablesManaged(c.Family, c.Table) && !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

// nftDroppers lists foreign nft tables with a filter chain that drops.
func nftDroppers(rs NftRuleset) []string {
	var out []string
	seen := map[string]bool{}
	for _, hook := range []string{"input", "output"} {
		for _, c := range rs.ForeignBaseChains(hook) {
			key := c.Family + " " + c.Table
			if rs.Filters(c) && !seen[key] {
				seen[key] = true
				out = append(out, key)
			}
		}
	}
	return out
}

func without(list, drop []string) []string {
	var out []string
	for _, x := range list {
		keep := true
		for _, d := range drop {
			keep = keep && x != d
		}
		if keep {
			out = append(out, x)
		}
	}
	return out
}

func alsoDrop(names []string) []string {
	if len(names) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("other rulesets also drop traffic: %s. Their drops apply no matter what sush allows", strings.Join(names, ", "))}
}

func nftLabel(tables []string) []string {
	var out []string
	for _, t := range tables {
		out = append(out, "nft table "+t)
	}
	return out
}

// Candidates lists every backend whose tool is installed.
func Candidates(f detect.Facts, rs NftRuleset) []Candidate {
	var out []Candidate
	state := func(active bool) string {
		if active {
			return "active"
		}
		return "installed"
	}
	if f.Bins["ufw"] {
		out = append(out, Candidate{"ufw", state(f.UFWActive)})
	}
	if f.Bins["firewall-cmd"] {
		out = append(out, Candidate{"firewalld", state(f.Firewalld)})
	}
	if f.Bins["nft"] {
		s := "installed"
		if len(nftDroppers(rs)) > 0 {
			s = "drops traffic"
		}
		if len(sushTables(rs)) > 0 {
			s = "holds sush rules"
		}
		out = append(out, Candidate{"nft", s})
	}
	if hasIptables(f) {
		s := "installed"
		if v := uniqueVariants(f.IptDrops); len(v) > 0 {
			s = "drops traffic (" + strings.Join(v, ", ") + ")"
		}
		if v := uniqueVariants(f.IptSush); len(v) > 0 {
			s = "holds sush rules (" + strings.Join(v, ", ") + ")"
		}
		out = append(out, Candidate{"iptables", s})
	}
	return out
}

// Auto picks a backend: an active manager first, then wherever sush rules
// already live, then an existing iptables ruleset that drops, then nft,
// then iptables.
func Auto(f detect.Facts, rs NftRuleset) (Choice, error) {
	nftSush := sushTables(rs)
	iptSush := uniqueVariants(f.IptSush)
	leftover := func() []string {
		var w []string
		if len(nftSush) > 0 {
			w = append(w, "sush rules from an earlier backend still live in nftables ("+strings.Join(nftSush, ", ")+"); see them with --backend nft")
		}
		if len(iptSush) > 0 {
			w = append(w, "sush rules from an earlier backend still live in iptables ("+strings.Join(iptSush, ", ")+"); see them with --backend iptables")
		}
		return w
	}
	switch {
	case f.UFWActive && f.Firewalld:
		return Choice{}, errors.New("ufw and firewalld are both active; pick one with --backend")
	case f.UFWActive:
		return Choice{Name: "ufw", Why: "ufw is active", Warnings: leftover()}, nil
	case f.Firewalld:
		return Choice{Name: "firewalld", Why: "firewalld is running", Warnings: leftover()}, nil
	}
	iptDrop := uniqueVariants(f.IptDrops)
	nftDrop := nftDroppers(rs)
	if len(nftSush) > 0 && f.Bins["nft"] {
		others := append(append([]string{}, iptDrop...), nftLabel(without(nftDrop, nftSush))...)
		return Choice{Name: "nft", Why: "sush rules already live in nftables", Warnings: alsoDrop(others)}, nil
	}
	if len(iptSush) > 0 {
		others := append(without(iptDrop, iptSush), nftLabel(nftDrop)...)
		return Choice{Name: "iptables", Why: "sush rules already live in iptables (" + strings.Join(iptSush, ", ") + ")", Warnings: alsoDrop(others)}, nil
	}
	droppers := append(append([]string{}, iptDrop...), nftLabel(nftDrop)...)
	switch {
	case len(droppers) > 1:
		return Choice{}, fmt.Errorf("%d rulesets drop traffic: %s; pick one with --backend", len(droppers), strings.Join(droppers, ", "))
	case len(iptDrop) == 1:
		return Choice{Name: "iptables", Why: "existing iptables ruleset (" + iptDrop[0] + ") drops traffic"}, nil
	case f.Bins["nft"]:
		return Choice{Name: "nft", Why: "nftables available, no firewall manager active"}, nil
	case hasIptables(f):
		return Choice{Name: "iptables", Why: "only iptables available"}, nil
	}
	return Choice{}, errors.New("no firewall tool found (need nft, iptables, ufw or firewalld)")
}

// Choose applies the backend knob: auto, ask (through the callback, which
// gets the candidates and the auto choice as default) or a backend name.
func Choose(mode string, f detect.Facts, rs NftRuleset, ask func([]Candidate, Choice) (string, error)) (Choice, error) {
	switch mode {
	case "", "auto":
		return Auto(f, rs)
	case "ask":
		def, err := Auto(f, rs)
		if err != nil {
			def = Choice{}
		}
		cands := Candidates(f, rs)
		name, err := ask(cands, def)
		if err != nil {
			return Choice{}, err
		}
		if name == def.Name && name != "" {
			return def, nil
		}
		for _, c := range cands {
			if c.Name == name {
				return forced(name, f, "picked at the prompt")
			}
		}
		return Choice{}, fmt.Errorf("%q is not one of the candidates", name)
	case "ufw", "firewalld", "nft", "iptables":
		return forced(mode, f, "set with --backend or backend = "+mode)
	}
	return Choice{}, fmt.Errorf("unknown backend %q", mode)
}

func forced(name string, f detect.Facts, why string) (Choice, error) {
	c := Choice{Name: name, Why: why}
	switch name {
	case "ufw":
		if !f.Bins["ufw"] {
			return c, errors.New("ufw is not installed")
		}
	case "firewalld":
		if !f.Bins["firewall-cmd"] {
			return c, errors.New("firewalld is not installed")
		}
		if !f.Firewalld {
			return c, errors.New("firewalld is not running")
		}
	case "nft":
		if !f.Bins["nft"] {
			return c, errors.New("nft is not installed")
		}
	case "iptables":
		if !hasIptables(f) {
			return c, errors.New("iptables is not installed")
		}
	}
	if name == "nft" || name == "iptables" {
		if f.UFWActive {
			c.Warnings = append(c.Warnings, "ufw is active; rules added through "+name+" may be overridden by it")
		}
		if f.Firewalld {
			c.Warnings = append(c.Warnings, "firewalld is active; rules added through "+name+" may be overridden by it")
		}
	}
	return c, nil
}

// iptPair picks the v4/v6 binaries of the variant sush should use.
func iptPair(f detect.Facts) (string, string) {
	var pick string
	switch {
	case len(f.IptSush) > 0:
		pick = f.IptSush[0]
	case len(f.IptDrops) > 0:
		pick = f.IptDrops[0]
	case f.Bins["iptables"] || f.Bins["ip6tables"]:
		pick = "iptables"
	case f.Bins["iptables-nft"] || f.Bins["ip6tables-nft"]:
		pick = "iptables-nft"
	default:
		pick = "iptables-legacy"
	}
	suffix := strings.TrimPrefix(iptVariant(pick), "iptables")
	v4, v6 := "iptables"+suffix, "ip6tables"+suffix
	if !f.Bins[v4] {
		v4 = ""
	}
	if !f.Bins[v6] {
		v6 = ""
	}
	return v4, v6
}

// NewBackend builds the named backend from the host facts.
func NewBackend(name string, f detect.Facts, r runner.Runner) (Backend, error) {
	switch name {
	case "ufw":
		return NewUFW(r, f.UFWActive), nil
	case "firewalld":
		return NewFirewalld(r, f.FirewalldVersion), nil
	case "nft":
		return NewNft(r, f.Distro.Family, f.Bins["systemctl"]), nil
	case "iptables":
		v4, v6 := iptPair(f)
		if v4 == "" && v6 == "" {
			return nil, errors.New("no iptables binary found")
		}
		return NewIptables(r, v4, v6, f.Distro.Family, f.Bins), nil
	}
	return nil, fmt.Errorf("unknown backend %q", name)
}
