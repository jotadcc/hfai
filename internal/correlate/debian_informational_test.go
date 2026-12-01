package correlate

// SYNTHETIC inputs: a Debian inventory and two advisories for one (source
// package, CVE), built to exercise the conservative cross-source
// "unimportant" rule (design §5.3). Package names and CVE IDs are test
// constructions.

import (
	"testing"

	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

func debianInv(pkg, ver string) inventory.Inventory {
	return inventory.Inventory{
		Release:  system.OSRelease{ID: "debian", VersionCodename: "bookworm"},
		Arch:     "amd64",
		Packages: []dpkg.ResolvedPackage{{BinaryPackage: pkg, BinaryVersion: ver, SourcePackage: pkg, SourceVersion: ver}},
	}
}

// A tracker reading with a real urgency must outweigh an "unimportant" OSV
// reading for the same (package, CVE): the merged finding keeps normal weight
// and is never flagged informational, so the higher-severity reading cannot be
// silently zeroed (design §5.3, review item 2).
func TestDebianUnimportantLosesToRealUrgency(t *testing.T) {
	inv := debianInv("foo", "1.0-1")
	adv := map[string][]Advisory{
		"foo": {
			// Tracker: open, high urgency — a real, affected reading.
			{CVE: "CVE-SYNTHETIC-9001", SourcePackage: "foo", Status: "needed", Source: "debian-tracker", Priority: "high"},
			// OSV: the same CVE marked unimportant.
			{CVE: "CVE-SYNTHETIC-9001", SourcePackage: "foo", Status: "needed", Source: "debian-osv", Informational: true, Annotations: []string{"debian: unimportant"}},
		},
	}
	feeds := FeedSet{
		Primary:    []PrimarySource{{Name: "debian-tracker", Status: SourceStatus{Available: true}}, {Name: "debian-osv", Status: SourceStatus{Available: true}}},
		Advisories: adv,
	}
	f := findingFor(t, Correlate(inv, feeds), "CVE-SYNTHETIC-9001", "foo", "1.0-1")
	if f.Exposure != VulnerableNoFix {
		t.Fatalf("exposure = %s, want VULNERABLE_NO_FIX", f.Exposure)
	}
	if f.Informational {
		t.Fatalf("a high-urgency reading must defeat the unimportant flag: %+v", f)
	}
	if f.Priority != "high" {
		t.Fatalf("priority = %q, want high", f.Priority)
	}
}

// When every reading agrees the issue is unimportant, the merged finding stays
// informational (both primaries flagged it; no reading carries a real urgency).
func TestDebianUnimportantWhenEveryReadingAgrees(t *testing.T) {
	inv := debianInv("bar", "2.0-1")
	adv := map[string][]Advisory{
		"bar": {
			{CVE: "CVE-SYNTHETIC-9002", SourcePackage: "bar", Status: "needed", Source: "debian-tracker", Informational: true, Annotations: []string{"debian: unimportant"}},
			{CVE: "CVE-SYNTHETIC-9002", SourcePackage: "bar", Status: "needed", Source: "debian-osv", Informational: true, Annotations: []string{"debian: unimportant"}},
		},
	}
	feeds := FeedSet{
		Primary:    []PrimarySource{{Name: "debian-tracker", Status: SourceStatus{Available: true}}, {Name: "debian-osv", Status: SourceStatus{Available: true}}},
		Advisories: adv,
	}
	f := findingFor(t, Correlate(inv, feeds), "CVE-SYNTHETIC-9002", "bar", "2.0-1")
	if !f.Informational {
		t.Fatalf("every reading unimportant must stay informational: %+v", f)
	}
}
