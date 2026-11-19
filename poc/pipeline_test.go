package poc

import (
	"os"
	"testing"

	"github.com/jotadcc/hfai/poc/classify"
	"github.com/jotadcc/hfai/poc/cvetracker"
)

func parseCVEFixture(t *testing.T, name string) *cvetracker.CVE {
	t.Helper()
	f, err := os.Open("../testdata/stage0/ubuntu-cve-tracker/" + name)
	if err != nil {
		t.Fatalf("open fixture %s: %v", name, err)
	}
	defer f.Close()
	cve, err := cvetracker.Parse(f)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return cve
}

// TestFiveValidationCases runs the end-to-end pipeline (parse real CVE
// Tracker fixture -> look up noble status -> classify against an
// installed version) for the five real cases from docs/feasibility.md
// ("The five validation cases (all real, from Canonical data, noble)").
func TestFiveValidationCases(t *testing.T) {
	cases := []struct {
		name             string
		cveFixture       string
		sourcePackage    string
		installedVersion string
		wantState        classify.State
		wantDetail       classify.Detail
	}{
		{
			// Fixed version 3.6-7ubuntu4.3 is real (verified in cvetracker_test.go
			// against the fixture). No earlier real noble needrestart version
			// exists in any Stage 0 fixture (the OSV range only records
			// "introduced: 0"), so the installed version here is SYNTHETIC: a
			// tilde-suffixed variant of the real fixed version. It is a
			// deliberately constructed edge case (Debian EVR rules always sort
			// a "~"-suffixed string below the plain version it decorates), not
			// a value backed by any fixture.
			name:             "case 1: CVE-2024-11003 needrestart released, installed below fixed (synthetic)",
			cveFixture:       "CVE-2024-11003.json",
			sourcePackage:    "needrestart",
			installedVersion: "3.6-7ubuntu4.3~test",
			wantState:        classify.VulnerableFixAvailable,
		},
		{
			// Installed version 3.6-7ubuntu4.5 is REAL: docs/feasibility.md
			// records Canonical's own packages.ubuntu.com page showing this exact
			// version for needrestart/noble at the same moment Launchpad showed
			// 3.6-7ubuntu4.6 as newly published (a cache-staleness observation).
			// CAUTION: CVE-2026-124757's "released" status here is a snapshot
			// captured 2026-11-19 (see feasibility.md), not re-verified live.
			name:             "case 2: CVE-2026-124757 needrestart released, installed below fixed (real prior version, snapshot)",
			cveFixture:       "CVE-2026-124757.json",
			sourcePackage:    "needrestart",
			installedVersion: "3.6-7ubuntu4.5",
			wantState:        classify.VulnerableFixAvailable,
		},
		{
			// Same CVE/fixture, but the host already has the fixed version
			// installed: must be NOT_EXPOSED with the FIXED_INSTALLED detail,
			// distinguishable from a bare not-affected/DNE per feasibility.md.
			name:             "case 2b: CVE-2026-124757 needrestart released, fix already installed",
			cveFixture:       "CVE-2026-124757.json",
			sourcePackage:    "needrestart",
			installedVersion: "3.6-7ubuntu4.6",
			wantState:        classify.NotExposed,
			wantDetail:       classify.DetailFixedInstalled,
		},
		{
			// systemd/noble/deferred: no fixed version is published (the
			// description field holds a deferral date, "2026-11-13", not a
			// version). No systemd row exists in any Stage 0 fixture, so the
			// installed version is a HYPOTHETICAL placeholder — the deferred
			// state does not depend on it.
			name:             "case 3: CVE-2026-121876 systemd deferred (hypothetical installed version)",
			cveFixture:       "CVE-2026-121876.json",
			sourcePackage:    "systemd",
			installedVersion: "255.4-1ubuntu8.4",
			wantState:        classify.VulnerableDeferred,
		},
		{
			// xz-utils/noble/not-affected (the CVE-2024-3094 backdoor): Canonical
			// states no released version of Ubuntu was ever affected. Installed
			// version is a HYPOTHETICAL placeholder — not-affected does not
			// depend on it.
			name:             "case 4: CVE-2024-3094 xz-utils not-affected (hypothetical installed version)",
			cveFixture:       "CVE-2024-3094.json",
			sourcePackage:    "xz-utils",
			installedVersion: "5.4.5-0.3ubuntu0.2",
			wantState:        classify.NotExposed,
		},
		{
			// mistune/noble/needs-triage: Canonical has not yet assessed this
			// CVE against noble. Installed version is a HYPOTHETICAL placeholder
			// — needs-triage does not depend on it, and must fail closed to
			// UNKNOWN rather than NOT_EXPOSED.
			name:             "case 5: CVE-2026-97699 mistune needs-triage (hypothetical installed version)",
			cveFixture:       "CVE-2026-97699.json",
			sourcePackage:    "mistune",
			installedVersion: "3.0.2-1",
			wantState:        classify.Unknown,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cve := parseCVEFixture(t, c.cveFixture)
			got := Evaluate(cve, "noble", c.sourcePackage, c.installedVersion)
			if got.State != c.wantState {
				t.Errorf("State = %q, want %q (reason: %s)", got.State, c.wantState, got.Reason)
			}
			if got.Detail != c.wantDetail {
				t.Errorf("Detail = %q, want %q", got.Detail, c.wantDetail)
			}
		})
	}
}

// TestEvaluateMissingReleaseFailsClosedToUnknown confirms that a release
// codename absent from the CVE fixture (e.g. querying "bionic" against a
// fixture that only has a "noble" row) classifies as UNKNOWN rather than
// NOT_EXPOSED.
func TestEvaluateMissingReleaseFailsClosedToUnknown(t *testing.T) {
	cve := parseCVEFixture(t, "CVE-2024-3094.json")
	got := Evaluate(cve, "plucky", "xz-utils", "1.0-1")
	if got.State != classify.Unknown {
		t.Errorf("State = %q, want UNKNOWN for a release codename not present in the fixture", got.State)
	}
}
