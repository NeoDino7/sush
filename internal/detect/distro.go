// Package detect finds out which distro sush runs on and which firewall
// tools are installed and active.
package detect

import "strings"

// Family groups distros that share packaging, paths and services.
type Family string

const (
	Arch    Family = "arch"
	Debian  Family = "debian"
	RHEL    Family = "rhel"
	Unknown Family = "unknown"
)

// Distro is the host as described by /etc/os-release.
type Distro struct {
	ID, Name string
	Family   Family
}

// ParseOSRelease reads ID, ID_LIKE and PRETTY_NAME from os-release content.
// The Family comes from ID, then from each ID_LIKE token in order.
func ParseOSRelease(content string) Distro {
	d := Distro{Family: Unknown}
	var like string
	for _, line := range strings.Split(content, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = unquote(strings.TrimSpace(v))
		switch k {
		case "ID":
			d.ID = v
		case "ID_LIKE":
			like = v
		case "PRETTY_NAME":
			d.Name = v
		}
	}
	for _, tok := range append([]string{d.ID}, strings.Fields(like)...) {
		if f := familyOf(tok); f != Unknown {
			d.Family = f
			break
		}
	}
	return d
}

func familyOf(id string) Family {
	switch id {
	case "arch", "archlinux":
		return Arch
	case "debian", "ubuntu":
		return Debian
	case "rhel", "fedora", "centos":
		return RHEL
	}
	return Unknown
}

// unquote strips one pair of matching single or double quotes.
func unquote(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}
