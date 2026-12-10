package detect

import (
	"os"
	"path/filepath"
	"testing"
)

func readFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "os-release", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseOSRelease(t *testing.T) {
	cases := []struct {
		fixture string
		want    Distro
	}{
		{"arch", Distro{ID: "arch", Name: "Arch Linux", Family: Arch}},
		{"debian", Distro{ID: "debian", Name: "Debian GNU/Linux 13 (trixie)", Family: Debian}},
		{"ubuntu", Distro{ID: "ubuntu", Name: "Ubuntu 24.04.5 LTS", Family: Debian}},
		{"rhel", Distro{ID: "rhel", Name: "Red Hat Enterprise Linux 9.9 (Plow)", Family: RHEL}},
		{"rocky", Distro{ID: "rocky", Name: "Rocky Linux 9.9 (Blue Onyx)", Family: RHEL}},
		{"alma", Distro{ID: "almalinux", Name: "AlmaLinux 9.9 (Chartreuse Bobcat)", Family: RHEL}},
		{"fedora", Distro{ID: "fedora", Name: "Fedora Linux 41 (Container Image)", Family: RHEL}},
	}
	for _, c := range cases {
		t.Run(c.fixture, func(t *testing.T) {
			got := ParseOSRelease(readFixture(t, c.fixture))
			if got != c.want {
				t.Fatalf("got  %+v\nwant %+v", got, c.want)
			}
		})
	}
	t.Run("gentoo", func(t *testing.T) {
		got := ParseOSRelease("ID=gentoo\n")
		if got.Family != Unknown || got.ID != "gentoo" {
			t.Fatalf("got %+v, want ID gentoo and Family %q", got, Unknown)
		}
	})
}
