package dpkgquery

import (
	"os"
	"strings"
	"testing"
)

// TestParseFixtureFile exercises the real fixture captured during the
// Stage 0 assessment (testdata/stage0/dpkg/dpkg-query-sample.txt), format:
// binary|binVersion|arch|source|sourceVersion|db:Status-Abbrev. Every row in
// that file is installed ("ii "); it covers binNMU (acl), epoch mismatch
// (bsdutils/util-linux) and fully decoupled versioning (cpp/gcc-defaults).
func TestParseFixtureFile(t *testing.T) {
	f, err := os.Open("../../testdata/stage0/dpkg/dpkg-query-sample.txt")
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	defer f.Close()

	pkgs, err := Parse(f)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	want := []InstalledPackage{
		{BinaryPackage: "bash", BinaryVersion: "5.2.37-2+b10", Architecture: "amd64", SourcePackage: "bash", SourceVersion: "5.2.37-2"},
		{BinaryPackage: "coreutils", BinaryVersion: "9.7-3", Architecture: "amd64", SourcePackage: "coreutils", SourceVersion: "9.7-3"},
		{BinaryPackage: "dpkg", BinaryVersion: "1.22.22", Architecture: "amd64", SourcePackage: "dpkg", SourceVersion: "1.22.22"},
		{BinaryPackage: "acl", BinaryVersion: "2.3.2-2+b1", Architecture: "amd64", SourcePackage: "acl", SourceVersion: "2.3.2-2"},
		{BinaryPackage: "bsdutils", BinaryVersion: "1:2.41.5-0+deb13u1", Architecture: "amd64", SourcePackage: "util-linux", SourceVersion: "2.41.5-0+deb13u1"},
		{BinaryPackage: "cpp", BinaryVersion: "4:14.2.0-1", Architecture: "amd64", SourcePackage: "gcc-defaults", SourceVersion: "1.220"},
	}
	if len(pkgs) != len(want) {
		t.Fatalf("got %d packages, want %d: %+v", len(pkgs), len(want), pkgs)
	}
	for i, w := range want {
		if pkgs[i] != w {
			t.Errorf("row %d: got %+v, want %+v", i, pkgs[i], w)
		}
	}

	// binNMU and decoupled versioning: source version must never be derived
	// from the binary version string.
	for _, p := range pkgs {
		if p.BinaryPackage == "acl" && p.SourceVersion != "2.3.2-2" {
			t.Errorf("acl: binNMU binary version leaked into source version: %q", p.SourceVersion)
		}
		if p.BinaryPackage == "cpp" && p.SourceVersion != "1.220" {
			t.Errorf("cpp: decoupled source version not preserved: %q", p.SourceVersion)
		}
	}
}

// TestParseFixtureFormatDropsNonInstalled adds synthetic rows (not present
// in the real fixture, which happens to contain only installed packages)
// using dpkg's real abbreviated-status codes: "rc " (desired=remove,
// status=config-files-remaining) and "iU " (desired=install,
// status=unpacked-but-not-configured) to confirm both are dropped.
func TestParseFixtureFormatDropsNonInstalled(t *testing.T) {
	input := strings.Join([]string{
		"bash|5.2.37-2+b10|amd64|bash|5.2.37-2|ii ",
		"oldpkg|1.0-1|amd64|oldpkg|1.0-1|rc ",
		"halfpkg|2.0-1|amd64|halfpkg|2.0-1|iU ",
	}, "\n") + "\n"

	pkgs, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(pkgs) != 1 {
		t.Fatalf("got %d packages, want 1 (only bash is installed): %+v", len(pkgs), pkgs)
	}
	if pkgs[0].SourcePackage != "bash" {
		t.Errorf("got %q, want bash", pkgs[0].SourcePackage)
	}
}

// TestParsePipelineFormat exercises the alternate pipeline format from
// docs/feasibility.md: source|sourceVersion|binary|binVersion|arch|Status,
// kept only when Status is exactly "install ok installed". This format is
// not present as a committed fixture file; the rows below are synthetic,
// built directly from the field layout documented in feasibility.md.
func TestParsePipelineFormat(t *testing.T) {
	input := strings.Join([]string{
		"needrestart|3.6-7ubuntu4.3|needrestart|3.6-7ubuntu4.3|amd64|install ok installed",
		"oldpkg|1.0-1|oldpkg|1.0-1|amd64|deinstall ok config-files",
		"halfpkg|2.0-1|halfpkg|2.0-1|amd64|half-installed ok unpacked",
	}, "\n") + "\n"

	pkgs, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(pkgs) != 1 {
		t.Fatalf("got %d packages, want 1: %+v", len(pkgs), pkgs)
	}
	want := InstalledPackage{
		SourcePackage: "needrestart", SourceVersion: "3.6-7ubuntu4.3",
		BinaryPackage: "needrestart", BinaryVersion: "3.6-7ubuntu4.3",
		Architecture: "amd64",
	}
	if pkgs[0] != want {
		t.Errorf("got %+v, want %+v", pkgs[0], want)
	}
}

func TestParseRejectsMalformedLine(t *testing.T) {
	_, err := Parse(strings.NewReader("too|few|fields\n"))
	if err == nil {
		t.Fatal("expected an error for a malformed line, got nil")
	}
}

// TestDistinctSourceVersions confirms every distinct installed source
// version per source package is retained (e.g. multiple installed kernel
// ABIs), not collapsed to one.
func TestDistinctSourceVersions(t *testing.T) {
	pkgs := []InstalledPackage{
		{SourcePackage: "linux", SourceVersion: "6.8.0-1", BinaryPackage: "linux-image-6.8.0-1-generic"},
		{SourcePackage: "linux", SourceVersion: "6.8.0-2", BinaryPackage: "linux-image-6.8.0-2-generic"},
		{SourcePackage: "linux", SourceVersion: "6.8.0-2", BinaryPackage: "linux-headers-6.8.0-2-generic"},
		{SourcePackage: "bash", SourceVersion: "5.2.37-2", BinaryPackage: "bash"},
	}
	got := DistinctSourceVersions(pkgs)
	want := []SourceVersion{
		{SourcePackage: "linux", SourceVersion: "6.8.0-1"},
		{SourcePackage: "linux", SourceVersion: "6.8.0-2"},
		{SourcePackage: "bash", SourceVersion: "5.2.37-2"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d distinct versions, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i] != w {
			t.Errorf("row %d: got %+v, want %+v", i, got[i], w)
		}
	}
}
