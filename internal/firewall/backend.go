package firewall

import (
	"fmt"
	"strings"

	"github.com/NeoDino7/sush/internal/runner"
)

// Policy is the effective default for traffic no rule decides.
type Policy int

const (
	PolicyAllow Policy = iota
	PolicyDeny
)

func (p Policy) String() string {
	if p == PolicyDeny {
		return "deny"
	}
	return "allow"
}

// Plan is the list of native commands a change needs, plus notes for the user.
type Plan struct {
	Cmds     []runner.Cmd
	Warnings []string
}

// Backend translates sush rules for one firewall tool. Methods read live
// state through runner.Runner.Query and never change anything themselves:
// the caller applies Plan.Cmds.
type Backend interface {
	Name() string
	// Rules returns sush's own rules and the foreign rules sush can parse,
	// each in evaluation order.
	Rules() (sush, foreign []Rule, err error)
	// Default is the effective policy: deny when the chain policy drops or
	// a trailing catch-all drop/reject exists.
	Default(d Direction) (Policy, error)
	Add(r Rule, temp bool) (Plan, error)
	Delete(r Rule, temp bool) (Plan, error)
	SetDefault(p Policy, d Direction, temp bool) (Plan, error)
	// Promote makes a rule added with --temp permanent, in place.
	Promote(r Rule) (Plan, error)
	// Persist makes applied changes survive a reboot; run it when !temp.
	Persist() (Plan, error)
	// List returns the native listing text.
	List() (string, error)
}

// Rule tags: backends that can carry a comment mark sush rules with
// "sush: <canonical rule>", or "sush-temp: <canonical rule>" for rules added
// with --temp, which saving the ruleset leaves out.
const (
	tagPrefix     = "sush: "
	tempTagPrefix = "sush-temp: "
)

func tagFor(r Rule, temp bool) string {
	if temp {
		return tempTagPrefix + r.String()
	}
	return tagPrefix + r.String()
}

// parseTag reads a sush rule tag back into the rule, Temp set for temp tags.
func parseTag(c string) (Rule, bool) {
	text, temp := strings.CutPrefix(c, tempTagPrefix)
	if !temp {
		var ok bool
		if text, ok = strings.CutPrefix(c, tagPrefix); !ok {
			return Rule{}, false
		}
	}
	r, err := ParseRule(strings.Fields(text))
	if err != nil {
		return Rule{}, false
	}
	r.Temp = temp
	return r, true
}

// find returns the rule in rules with r's canonical form.
func find(rules []Rule, r Rule) (Rule, bool) {
	for _, x := range rules {
		if x.String() == r.String() {
			return x, true
		}
	}
	return Rule{}, false
}

// errTempDefault: the save step writes the live ruleset with its policy, so
// a --temp policy would outlive the reboot after the next permanent change.
func errTempDefault(name string) error {
	return fmt.Errorf("%s saves the live default policy with every permanent change, so it cannot be --temp; drop --temp", name)
}
