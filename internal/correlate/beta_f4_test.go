package correlate

// Private beta amd64 F4 (docs/beta/amd64-2026-11-20.md, docs/handoff.md §F4):
// when the CVE Tracker cross-check is enabled and it reports `ignored` for a
// package/CVE that OSV/OVAL only report as `needed`, the tracker's `ignored`
// wins so the finding is IGNORED_NO_FIX (still AFFECTED, no fix exists). The
// CVE IDs and package versions below are the real ones the beta recorded
// (mozjs115 / libmozjs-115-0t64 115.10.0-1, git 2.43.0-1ubuntu7.4); the noble
// `ignored` status mirrors the beta's validation table, not a live recapture
// (see testdata/feeds/cve-tracker/beta/README.md). The OSV `needed` reading is
// a test construction standing in for OSV/OVAL carrying no status taxonomy.

import (
	"testing"

	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

// ignoredVsNeeded builds a FeedSet where OSV says `needed` and the CVE Tracker
// cross-check says `ignored` for the same (CVE, source package). kev, when
// non-nil, is the CISA KEV set to attach.
func ignoredVsNeeded(pkg, cve string, kev map[string]bool) FeedSet {
	osv, oval := primaryUp()
	return FeedSet{
		OSV: osv, OVAL: oval,
		KEV: kev,
		Advisories: map[string][]Advisory{
			pkg: {
				{CVE: cve, SourcePackage: pkg, Status: "needed", Source: "osv"},
				{CVE: cve, SourcePackage: pkg, Status: "ignored", Source: "cve-tracker"},
			},
		},
	}
}

// TestTrackerIgnoredOutranksNeeded is the core F4 policy: tracker `ignored`
// beats OSV `needed`, so the merged finding is IGNORED_NO_FIX (still AFFECTED),
// and the conflict is recorded.
func TestTrackerIgnoredOutranksNeeded(t *testing.T) {
	inv := inventory.Inventory{
		Release:  system.OSRelease{VersionCodename: "noble"},
		Packages: []dpkg.ResolvedPackage{{SourcePackage: "git", SourceVersion: "2.43.0-1ubuntu7.4"}},
	}
	res := Correlate(inv, ignoredVsNeeded("git", "CVE-2018-1000021", nil))
	f := findingFor(t, res, "CVE-2018-1000021", "git", "2.43.0-1ubuntu7.4")
	if f.Exposure != IgnoredNoFix {
		t.Fatalf("exposure = %q, want IGNORED_NO_FIX (tracker ignored beats OSV needed)", f.Exposure)
	}
	if SummaryLabelFor(f.Exposure, f.ExposureDetail) != LabelAffected {
		t.Errorf("summary label = %q, want AFFECTED", SummaryLabelFor(f.Exposure, f.ExposureDetail))
	}
	if len(f.Annotations) == 0 || !contains(f.Annotations[0], "conflict") {
		t.Errorf("conflict should be recorded, got annotations %v", f.Annotations)
	}
}

// TestBetaF4MozjsIgnoredNoFixIsKEVExposed is beta F4 row 1: CVE-2024-9680
// (CISA KEV) on mozjs115 115.10.0-1. With the tracker enabled it is
// IGNORED_NO_FIX, and because it is a confirmed-exposed state the KEV flag is
// carried so the scorer's KEV floor can apply (asserted in internal/feeds
// TestBetaF4TrackerIgnoredScoresKEVFloor).
func TestBetaF4MozjsIgnoredNoFixIsKEVExposed(t *testing.T) {
	inv := inventory.Inventory{
		Release:  system.OSRelease{VersionCodename: "noble"},
		Packages: []dpkg.ResolvedPackage{{BinaryPackage: "libmozjs-115-0t64", BinaryVersion: "115.10.0-1", SourcePackage: "mozjs115", SourceVersion: "115.10.0-1"}},
	}
	res := Correlate(inv, ignoredVsNeeded("mozjs115", "CVE-2024-9680", map[string]bool{"CVE-2024-9680": true}))
	f := findingFor(t, res, "CVE-2024-9680", "mozjs115", "115.10.0-1")
	if f.Exposure != IgnoredNoFix {
		t.Fatalf("exposure = %q, want IGNORED_NO_FIX", f.Exposure)
	}
	if f.KnownExploited == nil || !*f.KnownExploited {
		t.Errorf("KnownExploited = %v, want true (CISA KEV)", f.KnownExploited)
	}
}

// TestBetaF4NeededWithoutTrackerStaysVulnerableNoFix proves the opt-in default:
// with no cve-tracker advisory present (the cross-check off, as it is by
// default), an OSV/OVAL `needed` still resolves to VULNERABLE_NO_FIX exactly as
// before this policy — IgnoredNoFix never appears without the tracker.
func TestBetaF4NeededWithoutTrackerStaysVulnerableNoFix(t *testing.T) {
	osv, oval := primaryUp()
	for _, pkg := range []struct{ name, cve, ver string }{
		{"mozjs115", "CVE-2024-9680", "115.10.0-1"},
		{"git", "CVE-2018-1000021", "2.43.0-1ubuntu7.4"},
	} {
		t.Run(pkg.name, func(t *testing.T) {
			inv := inventory.Inventory{
				Release:  system.OSRelease{VersionCodename: "noble"},
				Packages: []dpkg.ResolvedPackage{{SourcePackage: pkg.name, SourceVersion: pkg.ver}},
			}
			feeds := FeedSet{OSV: osv, OVAL: oval, Advisories: map[string][]Advisory{
				pkg.name: {{CVE: pkg.cve, SourcePackage: pkg.name, Status: "needed", Source: "osv"}},
			}}
			f := findingFor(t, Correlate(inv, feeds), pkg.cve, pkg.name, pkg.ver)
			if f.Exposure != VulnerableNoFix {
				t.Fatalf("exposure = %q, want VULNERABLE_NO_FIX (no tracker advisory, behaviour unchanged)", f.Exposure)
			}
			if len(f.Annotations) != 0 {
				t.Errorf("no conflict expected without a tracker reading, got %v", f.Annotations)
			}
		})
	}
}
