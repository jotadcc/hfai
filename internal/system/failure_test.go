package system

import (
	"errors"
	"strings"
	"testing"
)

// denylist mirrors the profanity/insult denylist already used by
// internal/render and internal/score tests.
var denylist = []string{"f#ck", "f*ck", "fuck", "fck", "sh*t", "sh#t", "shit", "crap", "damn", "bitch", "asshole", "idiot", "stupid", "dumb", "screwed"}

func assertClean(t *testing.T, s string) {
	t.Helper()
	low := strings.ToLower(s)
	for _, bad := range []string{"panic", "goroutine ", "runtime error", "0x"} {
		if strings.Contains(low, bad) {
			t.Errorf("output looks like a crash dump (%q):\n%s", bad, s)
		}
	}
	for _, bad := range denylist {
		if strings.Contains(low, bad) {
			t.Errorf("output contains denylisted %q:\n%s", bad, s)
		}
	}
}

// TestDetectUnsupportedDistros exercises every documented unsupported shape:
// a different distro entirely, an Ubuntu release the registry has never
// heard of, an Ubuntu release the registry explicitly rejects as end of
// life, and an unsupported CPU architecture. Each must fail closed with a
// *UnsupportedError (or, for the architecture case, a plain clean error)
// that names what was detected, never a panic.
func TestDetectUnsupportedDistros(t *testing.T) {
	for _, tc := range []struct {
		name, osRelease, arch, wantContains string
	}{
		{"debian 10 (buster, not in registry)", "ID=debian\nVERSION_ID=\"10\"\nVERSION_CODENAME=buster\n", "amd64", "ubuntu 24.04 (noble)"},
		{"ubuntu 22.04 (not in registry)", "ID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\n", "amd64", "ubuntu 24.04 (noble)"},
		{"ubuntu 24.10 (rejected, end of life)", "ID=ubuntu\nVERSION_ID=\"24.10\"\nVERSION_CODENAME=oracular\n", "amd64", "end of life"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := Detect(Dependencies{GOARCH: tc.arch, ReadFile: func(path string) ([]byte, error) {
				if path == "/etc/os-release" {
					return []byte(tc.osRelease), nil
				}
				return []byte("synthetic-kernel\n"), nil
			}})
			if err == nil {
				t.Fatal("expected an unsupported-distro error")
			}
			var unsupported *UnsupportedError
			if !errors.As(err, &unsupported) {
				t.Fatalf("error = %v, want *UnsupportedError", err)
			}
			if !strings.Contains(err.Error(), tc.wantContains) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantContains)
			}
			assertClean(t, err.Error())
		})
	}
}

// TestDetectMissingEmptyMalformedOSRelease confirms every way os-release can
// fail to be read or parsed produces a clean error (not necessarily
// *UnsupportedError, since the release could not even be identified), never a
// panic.
func TestDetectMissingEmptyMalformedOSRelease(t *testing.T) {
	for _, tc := range []struct {
		name    string
		readErr error
		content string
	}{
		{"missing file", errors.New("open /etc/os-release: no such file or directory"), ""},
		{"empty file", nil, ""},
		{"malformed: unterminated quote", nil, "ID=\"ubuntu\nVERSION_ID=\"24.04\"\n"},
		{"malformed: invalid assignment", nil, "not-an-assignment-line\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := Detect(Dependencies{GOARCH: "amd64", ReadFile: func(path string) ([]byte, error) {
				if path != "/etc/os-release" {
					return []byte("synthetic-kernel\n"), nil
				}
				if tc.readErr != nil {
					return nil, tc.readErr
				}
				return []byte(tc.content), nil
			}})
			if err == nil {
				t.Fatal("expected an error")
			}
			assertClean(t, err.Error())
		})
	}
}

// TestDetectUnsupportedArchitecture confirms an architecture outside
// amd64/arm64 fails closed with a clean error naming the architecture, even
// on an otherwise-supported Ubuntu 24.04 release.
func TestDetectUnsupportedArchitecture(t *testing.T) {
	_, _, _, err := Detect(Dependencies{GOARCH: "riscv64", ReadFile: func(path string) ([]byte, error) {
		if path == "/etc/os-release" {
			return []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n"), nil
		}
		return []byte("synthetic-kernel\n"), nil
	}})
	if err == nil {
		t.Fatal("expected an unsupported-architecture error")
	}
	if !strings.Contains(err.Error(), "riscv64") {
		t.Fatalf("error %q does not name the unsupported architecture", err.Error())
	}
	var unsupported *UnsupportedError
	if errors.As(err, &unsupported) {
		t.Fatal("an architecture failure must not be reported as an UnsupportedError (that error only names the OS release)")
	}
	assertClean(t, err.Error())
}

// TestDetectMissingRunningKernel confirms a readable, supported os-release
// paired with an unreadable or empty running-kernel source fails closed with
// a clean error, never a panic, since a running kernel is required for any
// later kernel-CVE assessment.
func TestDetectMissingRunningKernel(t *testing.T) {
	for _, tc := range []struct {
		name          string
		kernelErr     error
		kernelContent string
	}{
		{"unreadable kernel source", errors.New("open /proc/sys/kernel/osrelease: permission denied"), ""},
		{"empty kernel string", nil, "   \n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := Detect(Dependencies{GOARCH: "amd64", ReadFile: func(path string) ([]byte, error) {
				if path == "/etc/os-release" {
					return []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n"), nil
				}
				if tc.kernelErr != nil {
					return nil, tc.kernelErr
				}
				return []byte(tc.kernelContent), nil
			}})
			if err == nil {
				t.Fatal("expected an error")
			}
			assertClean(t, err.Error())
		})
	}
}
