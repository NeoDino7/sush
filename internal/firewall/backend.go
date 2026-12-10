package firewall

import "github.com/NeoDino7/sush/internal/runner"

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
	// Persist makes applied changes survive a reboot; run it when !temp.
	Persist() (Plan, error)
	// List returns the native listing text.
	List() (string, error)
}
