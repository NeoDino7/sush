package shell

import (
	"sort"
	"strings"
	"unicode/utf8"
)

// grammarFamilies are the sush command families whose grammar Complete knows.
var grammarFamilies = []string{"firewall"}

// builtinNames are the shell built-ins offered as first words.
var builtinNames = []string{"cd", "exit", "export", "help"}

var (
	firewallSubcommands = []string{"allow", "deny", "reject", "delete", "default", "list", "status", "help"}
	firewallFlags       = []string{"--backend", "--dry-run", "--temp", "--yes"}
	ruleKeywords        = []string{"in", "out", "from", "to", "port", "proto"}
)

// Complete returns the sorted full-word candidates for the word being typed
// at the end of line. A line ending in a blank completes a new, empty word.
func Complete(line string) []string {
	prev := strings.Fields(line)
	cur := ""
	if len(prev) > 0 && !endsWithBlank(line) {
		cur = prev[len(prev)-1]
		prev = prev[:len(prev)-1]
	}
	var out []string
	for _, c := range candidates(prev, cur) {
		if strings.HasPrefix(c, cur) {
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

func endsWithBlank(s string) bool {
	return s == "" || strings.HasSuffix(s, " ") || strings.HasSuffix(s, "\t")
}

// candidates lists every word that may follow prev, before prefix filtering.
func candidates(prev []string, cur string) []string {
	if len(prev) == 0 {
		return append(append([]string(nil), grammarFamilies...), builtinNames...)
	}
	if prev[0] == "sush" {
		prev = prev[1:]
		if len(prev) == 0 {
			return grammarFamilies
		}
	}
	if prev[0] == "firewall" {
		return firewallCandidates(prev[1:], cur)
	}
	return nil
}

func firewallCandidates(args []string, cur string) []string {
	var w []string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--backend":
			i++
			if i == len(args) {
				return nil // the word being typed is the backend name
			}
		case strings.HasPrefix(a, "-"):
		default:
			w = append(w, a)
		}
	}
	if strings.HasPrefix(cur, "-") {
		return firewallFlags
	}
	if len(w) == 0 {
		return firewallSubcommands
	}
	switch w[0] {
	case "allow", "deny", "reject":
		return ruleCandidates(w[1:])
	case "delete":
		if len(w) == 1 {
			return []string{"allow", "deny", "reject"}
		}
		if isAction(w[1]) {
			return ruleCandidates(w[2:])
		}
	case "default":
		if len(w) == 1 {
			return []string{"allow", "deny"}
		}
		if len(w) == 2 && (w[1] == "allow" || w[1] == "deny") {
			return []string{"in", "out"}
		}
	}
	return nil
}

func isAction(w string) bool {
	return w == "allow" || w == "deny" || w == "reject"
}

// ruleCandidates completes the keyword part of a rule (words after the
// action). Each keyword appears at most once and in/out drop out once a
// direction is given; values of from, to and port are free text.
func ruleCandidates(words []string) []string {
	used := map[string]bool{}
	for i := 0; i < len(words); i++ {
		switch k := words[i]; k {
		case "from", "to", "port", "proto":
			used[k] = true
			if i+1 == len(words) {
				if k == "proto" {
					return []string{"any", "tcp", "udp"}
				}
				return nil
			}
			i++
		case "in", "input", "incoming", "out", "output", "outgoing":
			used["in"], used["out"] = true, true
		}
	}
	var out []string
	for _, k := range ruleKeywords {
		if !used[k] {
			out = append(out, k)
		}
	}
	return out
}

// completer adapts Complete to readline.AutoCompleter, which wants the
// missing suffix of each candidate plus the length of the typed prefix.
type completer struct{}

func (completer) Do(line []rune, pos int) ([][]rune, int) {
	if pos < 0 || pos > len(line) {
		pos = len(line)
	}
	head := string(line[:pos])
	cur := ""
	if f := strings.Fields(head); len(f) > 0 && !endsWithBlank(head) {
		cur = f[len(f)-1]
	}
	var out [][]rune
	for _, c := range Complete(head) {
		out = append(out, []rune(strings.TrimPrefix(c, cur)+" "))
	}
	return out, utf8.RuneCountInString(cur)
}
