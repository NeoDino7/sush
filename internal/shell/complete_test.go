package shell

import (
	"reflect"
	"testing"
)

func TestComplete(t *testing.T) {
	tests := []struct {
		line string
		want []string
	}{
		{"fire", []string{"firewall"}},
		{"firewall a", []string{"allow"}},
		{"firewall d", []string{"default", "delete", "deny"}},
		{"firewall allow in p", []string{"port", "proto"}},
		{"firewall allow proto ", []string{"any", "tcp", "udp"}},
	}
	for _, tt := range tests {
		if got := Complete(tt.line); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Complete(%q) = %q, want %q", tt.line, got, tt.want)
		}
	}
}

func TestCompleteGrammar(t *testing.T) {
	tests := []struct {
		line string
		want []string
	}{
		{"", []string{"cd", "exit", "export", "firewall", "help"}},
		{"e", []string{"exit", "export"}},
		{"sush fire", []string{"firewall"}},
		{"sush ", []string{"firewall"}},
		{"firewall ", []string{"allow", "default", "delete", "deny", "help", "list", "reject", "status"}},
		{"firewall allow in ", []string{"from", "port", "proto", "to"}},
		{"firewall allow from 1.1.1.1 ", []string{"in", "out", "port", "proto", "to"}},
		{"firewall allow from ", nil},
		{"firewall allow port 53 ", []string{"from", "in", "out", "proto", "to"}},
		{"firewall allow incoming o", nil},
		{"firewall reject out proto tcp ", []string{"from", "port", "to"}},
		{"firewall delete ", []string{"allow", "deny", "reject"}},
		{"firewall delete allow i", []string{"in"}},
		{"firewall delete deny proto ", []string{"any", "tcp", "udp"}},
		{"firewall delete foo ", nil},
		{"firewall default ", []string{"allow", "deny"}},
		{"firewall default deny ", []string{"in", "out"}},
		{"firewall default deny in ", nil},
		{"firewall default bogus ", nil},
		{"firewall --dry-run a", []string{"allow"}},
		{"firewall --backend ", nil},
		{"firewall --backend nft a", []string{"allow"}},
		{"firewall allow --d", []string{"--dry-run"}},
		{"firewall list ", nil},
		{"ls -l", nil},
		{"cd ", nil},
	}
	for _, tt := range tests {
		got := Complete(tt.line)
		if len(got) == 0 && len(tt.want) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Complete(%q) = %q, want %q", tt.line, got, tt.want)
		}
	}
}

func TestCompleterDo(t *testing.T) {
	tests := []struct {
		line       string
		pos        int
		want       []string
		wantLength int
	}{
		{"firewall a", 10, []string{"llow "}, 1},
		{"firewall d", 10, []string{"efault ", "elete ", "eny "}, 1},
		{"firewall allow proto ", 21, []string{"any ", "tcp ", "udp "}, 0},
		{"fire xyz", 4, []string{"wall "}, 4},
		{"firewall allow", 14, []string{" "}, 5},
		{"ls -l", 5, nil, 0},
	}
	for _, tt := range tests {
		got, length := completer{}.Do([]rune(tt.line), tt.pos)
		var gotS []string
		for _, r := range got {
			gotS = append(gotS, string(r))
		}
		if !reflect.DeepEqual(gotS, tt.want) || (len(tt.want) > 0 && length != tt.wantLength) {
			t.Errorf("Do(%q, %d) = %q, %d; want %q, %d", tt.line, tt.pos, gotS, length, tt.want, tt.wantLength)
		}
	}
}
