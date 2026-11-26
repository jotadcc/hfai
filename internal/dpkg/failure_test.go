package dpkg

import (
	"context"
	"errors"
	"os/exec"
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

// TestParseGarbageLinesNeverPanics feeds Parse a battery of malformed
// dpkg-query output shapes (SYNTHETIC rows): wrong column counts, binary junk
// with embedded NUL bytes, and empty output. Every case must either return a
// clean, wrapped error or a parsed (possibly empty) result — never a panic.
func TestParseGarbageLinesNeverPanics(t *testing.T) {
	for _, tc := range []struct {
		name      string
		input     string
		wantError bool
	}{
		{"empty output", "", false},
		{"only blank lines", "\n\n   \n\t\n", false},
		{"too few columns", "pkg|1.0|bin|1.0|all\n", true},
		{"too many columns", "pkg|1.0|bin|1.0|all|install ok installed|extra\n", true},
		{"no separators at all", "this is not dpkg-query output at all", true},
		{"binary junk and NUL bytes in a field name", "\x00\x01\x02\xff|1.0|bin\x00pkg|1.0|all|install ok installed\n", false},
		{"only pipes", "||||\n", true},
		{"one giant garbage line, no newline", strings.Repeat("GARBAGE", 500), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkgs, err := Parse(strings.NewReader(tc.input))
			if tc.wantError {
				if err == nil {
					t.Fatalf("expected an error, got packages=%+v", pkgs)
				}
				assertClean(t, err.Error())
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

// TestParseHugeLineNeverPanics confirms a single dpkg-query line far beyond
// any realistic package record (bufio.Scanner's default 64KiB token limit)
// fails closed with a clean, wrapped error rather than panicking or silently
// truncating the record.
func TestParseHugeLineNeverPanics(t *testing.T) {
	huge := strings.Repeat("x", 128*1024)
	line := "pkg|1.0|" + huge + "|1.0|all|install ok installed\n"
	_, err := Parse(strings.NewReader(line))
	if err == nil {
		t.Fatal("expected an error for a line exceeding the scanner's token limit")
	}
	assertClean(t, err.Error())
}

// TestParseAcceptsAnyVersionSyntax confirms Parse itself never validates
// version string syntax (that is internal/correlate's job, against Debian
// Policy §5.6.12) — an installed row with an obviously invalid version string
// is still accepted as a literal value, not rejected or mangled.
func TestParseAcceptsAnyVersionSyntax(t *testing.T) {
	// SYNTHETIC row: an invalid version string ("not-a-version!!") must pass
	// through unchanged; it is not this package's job to reject it.
	row := "pkg|not-a-version!!|bin|not-a-version!!|all|install ok installed\n"
	pkgs, err := Parse(strings.NewReader(row))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(pkgs) != 1 || pkgs[0].SourceVersion != "not-a-version!!" || pkgs[0].BinaryVersion != "not-a-version!!" {
		t.Fatalf("unexpected packages: %+v", pkgs)
	}
}

// TestQueryDpkgQueryMissing confirms a Runner reporting that dpkg-query
// itself cannot be found (the exec.ErrNotFound sentinel, as a real exec.Cmd
// would return on a host with no dpkg) produces a clean, wrapped error — not
// a panic or a raw stack trace — so cmd/hfai can report it and exit cleanly.
func TestQueryDpkgQueryMissing(t *testing.T) {
	_, err := Query(context.Background(), func(context.Context, string, ...string) ([]byte, error) {
		return nil, &exec.Error{Name: "dpkg-query", Err: exec.ErrNotFound}
	})
	if err == nil {
		t.Fatal("expected an error")
	}
	if !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("error = %v, want it to wrap exec.ErrNotFound", err)
	}
	assertClean(t, err.Error())
}
