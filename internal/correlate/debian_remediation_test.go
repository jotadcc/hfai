package correlate

// SYNTHETIC inputs exercising Debian remediation surfacing: the §5.5 publication
// note on an exposed finding, and the §5.5/§6 bullseye end-of-life
// NO_VERIFIED_PATH. Package names, versions and CVE IDs are test constructions.

import (
	"testing"

	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

func debianInvCodename(codename, pkg, ver string) inventory.Inventory {
	return inventory.Inventory{
		Release:  system.OSRelease{ID: "debian", VersionCodename: codename},
		Arch:     "amd64",
		Packages: []dpkg.ResolvedPackage{{BinaryPackage: pkg, BinaryVersion: ver, SourcePackage: pkg, SourceVersion: ver}},
	}
}

// A resolved tracker reading with a published fix the host has not yet reached
// is VULNERABLE_FIX_AVAILABLE; remediation stays UNKNOWN (host apt evidence
// unwired) but its detail carries the §5.5 publication note.
func TestDebianPublicationNoteInUnknownRemediation(t *testing.T) {
	inv := debianInvCodename("bookworm", "foo", "1.0-1")
	adv := map[string][]Advisory{
		"foo": {{
			CVE: "CVE-SYNTHETIC-9100", SourcePackage: "foo", Status: "released", FixedVersion: "1.2-1",
			Source: "debian-tracker", Priority: "medium", PublicationNote: "fix published in bookworm-security 1.2-1",
		}},
	}
	feeds := FeedSet{
		Primary:    []PrimarySource{{Name: "debian-tracker", Status: SourceStatus{Available: true}}, {Name: "debian-osv", Status: SourceStatus{Available: true}}},
		Advisories: adv,
	}
	f := findingFor(t, Correlate(inv, feeds), "CVE-SYNTHETIC-9100", "foo", "1.0-1")
	if f.Exposure != VulnerableFixAvailable {
		t.Fatalf("exposure = %s, want VULNERABLE_FIX_AVAILABLE", f.Exposure)
	}
	if f.Remediation.Status != RemediationUnknown {
		t.Fatalf("remediation status = %s, want UNKNOWN (host apt not wired)", f.Remediation.Status)
	}
	if f.Remediation.Detail != "fix published in bookworm-security 1.2-1" {
		t.Fatalf("remediation detail = %q, want the publication note", f.Remediation.Detail)
	}
}

// A bullseye (end-of-life) open finding with no fix gets NO_VERIFIED_PATH, not
// the generic UNKNOWN: the release is out of support and ELTS is not used.
func TestBullseyeOpenFindingNoVerifiedPath(t *testing.T) {
	inv := debianInvCodename("bullseye", "bar", "2.0-1")
	adv := map[string][]Advisory{
		"bar": {{CVE: "CVE-SYNTHETIC-9101", SourcePackage: "bar", Status: "needed", Source: "debian-osv"}},
	}
	feeds := FeedSet{
		EndOfLife:  true,
		Notices:    []string{"Unsupported release: security support ended on 2026-08-31; newer CVEs are not assessed"},
		Primary:    []PrimarySource{{Name: "debian-osv", Status: SourceStatus{Available: true}}},
		Advisories: adv,
	}
	f := findingFor(t, Correlate(inv, feeds), "CVE-SYNTHETIC-9101", "bar", "2.0-1")
	if f.Exposure != VulnerableNoFix {
		t.Fatalf("exposure = %s, want VULNERABLE_NO_FIX", f.Exposure)
	}
	if f.Remediation.Status != RemediationNoVerifiedPath {
		t.Fatalf("remediation status = %s, want NO_VERIFIED_PATH (end of life)", f.Remediation.Status)
	}
}

// A bullseye finding that already has a published fix (VULNERABLE_FIX_AVAILABLE
// from a DLA range) is not an "open" CVE: it keeps UNKNOWN remediation, not the
// end-of-life NO_VERIFIED_PATH.
func TestBullseyeFixedFindingKeepsUnknown(t *testing.T) {
	inv := debianInvCodename("bullseye", "baz", "1.0-1")
	adv := map[string][]Advisory{
		"baz": {{CVE: "CVE-SYNTHETIC-9102", SourcePackage: "baz", Status: "released", FixedVersion: "1.1-1", Source: "debian-osv", Annotations: []string{"DLA-9999-1"}}},
	}
	feeds := FeedSet{
		EndOfLife:  true,
		Primary:    []PrimarySource{{Name: "debian-osv", Status: SourceStatus{Available: true}}},
		Advisories: adv,
	}
	f := findingFor(t, Correlate(inv, feeds), "CVE-SYNTHETIC-9102", "baz", "1.0-1")
	if f.Exposure != VulnerableFixAvailable {
		t.Fatalf("exposure = %s, want VULNERABLE_FIX_AVAILABLE", f.Exposure)
	}
	if f.Remediation.Status != RemediationUnknown {
		t.Fatalf("remediation status = %s, want UNKNOWN (a published fix is not an open CVE)", f.Remediation.Status)
	}
}

// An Ubuntu end-of-life finding (25.10) with no fix must not be forced to
// NO_VERIFIED_PATH by the Debian-only rule: its remediation path is unchanged.
func TestUbuntuEOLOpenFindingUnaffected(t *testing.T) {
	inv := inventory.Inventory{
		Release:  system.OSRelease{ID: "ubuntu", VersionCodename: "questing"},
		Arch:     "amd64",
		Packages: []dpkg.ResolvedPackage{{BinaryPackage: "qux", BinaryVersion: "1.0-1", SourcePackage: "qux", SourceVersion: "1.0-1"}},
	}
	adv := map[string][]Advisory{
		"qux": {{CVE: "CVE-SYNTHETIC-9103", SourcePackage: "qux", Status: "needed", Source: "osv"}},
	}
	feeds := FeedSet{
		EndOfLife:  true,
		OSV:        SourceStatus{Available: true},
		OVAL:       SourceStatus{Available: true},
		Advisories: adv,
	}
	f := findingFor(t, Correlate(inv, feeds), "CVE-SYNTHETIC-9103", "qux", "1.0-1")
	if f.Remediation.Status == RemediationNoVerifiedPath {
		t.Fatalf("Ubuntu EOL finding must not get the Debian end-of-life NO_VERIFIED_PATH: %+v", f.Remediation)
	}
}
