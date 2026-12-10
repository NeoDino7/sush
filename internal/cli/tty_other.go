//go:build !linux

package cli

import "io"

// isTerminal is false off Linux: sush targets Linux only.
func isTerminal(io.Reader) bool { return false }
