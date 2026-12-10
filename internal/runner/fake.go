package runner

import (
	"fmt"
	"strings"
)

// Response is a canned Query result for Fake.
type Response struct {
	Out string
	Err error
}

// Fake is a Runner for tests: Query answers from Responses, Apply records.
// Keys are the argv joined by single spaces.
type Fake struct {
	Responses map[string]Response
	FailApply map[string]error
	Queried   []Cmd
	Applied   []Cmd
}

func key(c Cmd) string { return strings.Join(c.Argv, " ") }

func (f *Fake) Query(c Cmd) (string, error) {
	f.Queried = append(f.Queried, c)
	k := key(c)
	r, ok := f.Responses[k]
	if !ok {
		return "", fmt.Errorf("fake: no response for %q", k)
	}
	return r.Out, r.Err
}

func (f *Fake) Apply(c Cmd) error {
	f.Applied = append(f.Applied, c)
	if err, ok := f.FailApply[key(c)]; ok {
		return err
	}
	return nil
}
