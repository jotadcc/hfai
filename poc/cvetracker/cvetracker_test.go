package cvetracker

import (
	"os"
	"testing"
)

func parseFixture(t *testing.T, name string) *CVE {
	t.Helper()
	f, err := os.Open("../../testdata/stage0/ubuntu-cve-tracker/" + name)
	if err != nil {
		t.Fatalf("open fixture %s: %v", name, err)
	}
	defer f.Close()
	cve, err := Parse(f)
	if err != nil {
		t.Fatalf("Parse %s: %v", name, err)
	}
	return cve
}

// TestStatusForRealFixtures cross-checks the noble status row for all five
// real validation-case fixtures against the values documented in
// docs/feasibility.md's "five validation cases" table.
func TestStatusForRealFixtures(t *testing.T) {
	cases := []struct {
		file          string
		sourcePackage string
		wantStatus    string
		wantFixed     string
	}{
		{"CVE-2024-11003.json", "needrestart", "released", "3.6-7ubuntu4.3"},
		{"CVE-2026-124757.json", "needrestart", "released", "3.6-7ubuntu4.6"},
		{"CVE-2026-121876.json", "systemd", "deferred", "2026-11-13"},
		{"CVE-2024-3094.json", "xz-utils", "not-affected", "5.4.5-0.3"},
		{"CVE-2026-97699.json", "mistune", "needs-triage", ""},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			cve := parseFixture(t, c.file)
			st, ok := cve.StatusFor(c.sourcePackage, "noble")
			if !ok {
				t.Fatalf("no noble status found for %s in %s", c.sourcePackage, c.file)
			}
			if st.Status != c.wantStatus {
				t.Errorf("status = %q, want %q", st.Status, c.wantStatus)
			}
			if st.Description != c.wantFixed {
				t.Errorf("description = %q, want %q", st.Description, c.wantFixed)
			}
		})
	}
}

func TestStatusForUnknownPackageOrRelease(t *testing.T) {
	cve := parseFixture(t, "CVE-2024-11003.json")
	if _, ok := cve.StatusFor("needrestart", "trusty"); ok {
		t.Error("expected no status row for a release codename not in the fixture")
	}
	if _, ok := cve.StatusFor("nonexistent-package", "noble"); ok {
		t.Error("expected no status row for a package not in the fixture")
	}
}
