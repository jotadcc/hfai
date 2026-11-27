package system

import (
	"errors"
	"strings"
	"testing"
)

func TestDetect(t *testing.T) {
	// Release examples are synthetic except for the specified Ubuntu fields.
	tests := []struct {
		name, release, arch string
		supported           bool
	}{
		{"ubuntu", "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n", "amd64", true},
		{"arm", "ID=ubuntu\nVERSION_ID='24.04'\nVERSION_CODENAME=noble\n", "arm64", true},
		{"debian", "ID=debian\nVERSION_ID=\"99\"\n", "amd64", false},
		{"fedora", "ID=fedora\nVERSION_ID=\"99\"\n", "amd64", false},
		{"architecture", "ID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n", "other", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, arch, kernel, err := Detect(Dependencies{GOARCH: tt.arch, ReadFile: func(path string) ([]byte, error) {
				if path == "/etc/os-release" {
					return []byte(tt.release), nil
				}
				return []byte("synthetic-kernel\n"), nil
			}})
			if (err == nil) != tt.supported {
				t.Fatalf("Detect: %v", err)
			}
			if tt.supported && (r.ID != "ubuntu" || arch != tt.arch || kernel.Running != "synthetic-kernel") {
				t.Fatalf("unexpected result: %+v %s %+v", r, arch, kernel)
			}
			if tt.name == "debian" {
				var unsupported *UnsupportedError
				if !errors.As(err, &unsupported) || !strings.Contains(err.Error(), "ubuntu 24.04 (noble)") {
					t.Fatalf("unexpected error: %v", err)
				}
			}
		})
	}
}
func TestParseOSRelease(t *testing.T) {
	r, err := ParseOSRelease(strings.NewReader("# comment\n\nID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n"))
	if err != nil || r.VersionCodename != "noble" {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := ParseOSRelease(strings.NewReader("ID=\"unfinished\n")); err == nil {
		t.Fatal("expected error")
	}
}
