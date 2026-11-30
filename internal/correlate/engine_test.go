package correlate

// All FeedSet values constructed directly in this file are SYNTHETIC inputs,
// built to exercise the engine's control flow (coverage gaps, dedupe, kernel
// reboot, remediation). Version strings reuse real needrestart/noble values
// from docs/feasibility.md where that keeps the case realistic, but the
// assembled FeedSet objects themselves are test constructions, not captures.

import (
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"

	"testing"
)

func boolPtr(b bool) *bool { return &b }

func findingFor(t *testing.T, res Result, cve, pkg, ver string) Finding {
	t.Helper()
	for _, f := range res.Findings {
		if f.CVE == cve && f.SourcePackage == pkg && f.InstalledVersion == ver {
			return f
		}
	}
	t.Fatalf("no finding for %s/%s/%s in %+v", cve, pkg, ver, res.Findings)
	return Finding{}
}

func primaryUp() (SourceStatus, SourceStatus) {
	return SourceStatus{Available: true}, SourceStatus{Available: true}
}

// noFindingForCVE fails if any finding for cve exists. Non-running kernel images
// are not scored (docs/scoring.md §Running kernel is the only scored kernel
// image), so their CVEs must not surface as findings.
func noFindingForCVE(t *testing.T, res Result, cve string) {
	t.Helper()
	for _, f := range res.Findings {
		if f.CVE == cve {
			t.Fatalf("CVE %s must not produce a scored finding (non-running kernel image), got %+v", cve, f)
		}
	}
}

// hasNonRunningImage reports whether the informational list carries a kernel
// image with the given binary package at the given source version.
func hasNonRunningImage(res Result, binary, srcVer string) bool {
	for _, img := range res.NonRunningKernelImages {
		if img.BinaryPackage == binary && img.SourceVersion == srcVer {
			return true
		}
	}
	return false
}

// SYNTHETIC inventory entries exercise unresolved source associations.
func TestUnresolvedInventorySourceCreatesCoverageGap(t *testing.T) {
	osv, oval := primaryUp()
	for _, tc := range []struct {
		name string
		pkg  dpkg.ResolvedPackage
	}{
		{"missing package", dpkg.ResolvedPackage{BinaryPackage: "example", SourceVersion: "1.0-1"}},
		{"missing version", dpkg.ResolvedPackage{BinaryPackage: "example", SourcePackage: "example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := Correlate(inventory.Inventory{Packages: []dpkg.ResolvedPackage{tc.pkg}}, FeedSet{OSV: osv, OVAL: oval})
			if res.Assessable || len(res.Coverage) != 1 || res.Coverage[0].Source != "inventory" {
				t.Fatalf("unresolved source must prevent assessment: %+v", res)
			}
		})
	}
}

// TestCorrelateReleasedFixAvailable is the end-to-end happy path using the
// real needrestart/noble fixed version 3.6-7ubuntu4.6 (USN-9151-1) against an
// earlier installed version.
func TestCorrelateReleasedFixAvailable(t *testing.T) {
	osv, oval := primaryUp()
	inv := inventory.Inventory{
		Release:  system.OSRelease{VersionCodename: "noble"},
		Packages: []dpkg.ResolvedPackage{{SourcePackage: "needrestart", SourceVersion: "3.6-7ubuntu4.5"}},
	}
	feeds := FeedSet{
		OSV: osv, OVAL: oval,
		Advisories: map[string][]Advisory{
			"needrestart": {{
				CVE: "CVE-2026-124757", SourcePackage: "needrestart", Status: "released",
				FixedVersion: "3.6-7ubuntu4.6", Source: "osv", Priority: "high",
				Ecosystem: "Ubuntu:24.04:LTS", Availability: "No subscription required",
			}},
		},
	}
	res := Correlate(inv, feeds)
	if !res.Assessable {
		t.Fatal("expected assessable result")
	}
	f := findingFor(t, res, "CVE-2026-124757", "needrestart", "3.6-7ubuntu4.5")
	if f.Exposure != VulnerableFixAvailable {
		t.Errorf("exposure = %q, want VULNERABLE_FIX_AVAILABLE", f.Exposure)
	}
	if SummaryLabelFor(f.Exposure, f.ExposureDetail) != LabelAffected {
		t.Error("summary label should be AFFECTED")
	}
}

// TestMultipleInstalledVersionsEachEvaluated confirms that installed kernel
// images other than the running one are not scored. The host runs an HWE 7.0
// kernel and carries two generic 6.8 images at different ABIs; neither is the
// running kernel, so (maintainer decision F7, docs/scoring.md §Running kernel is
// the only scored kernel image) neither produces a finding and both are listed
// as informational instead.
func TestMultipleInstalledVersionsEachEvaluated(t *testing.T) {
	osv, oval := primaryUp()
	inv := inventory.Inventory{
		Release: system.OSRelease{VersionCodename: "noble"},
		Arch:    "amd64",
		Kernel: system.KernelInfo{
			Running:               "7.0.0-10-generic",
			RunningBinaryPackage:  "linux-image-7.0.0-10-generic",
			ResolvedSourcePackage: "linux-signed-hwe-7.0",
			ResolvedSourceVersion: "7.0.0-10.10~24.04.1",
		},
		Packages: []dpkg.ResolvedPackage{
			// The running HWE image is installed (so the running kernel resolves);
			// the two generic 6.8 images are non-running and must be informational.
			{BinaryPackage: "linux-image-7.0.0-10-generic", SourcePackage: "linux-signed-hwe-7.0", SourceVersion: "7.0.0-10.10~24.04.1", BinaryVersion: "7.0.0-10.10~24.04.1"},
			{BinaryPackage: "linux-image-6.8.0-45-generic", SourcePackage: "linux", SourceVersion: "6.8.0-45.45", BinaryVersion: "6.8.0-45.45"},
			{BinaryPackage: "linux-image-6.8.0-50-generic", SourcePackage: "linux", SourceVersion: "6.8.0-50.51", BinaryVersion: "6.8.0-50.51"},
		},
	}
	feeds := FeedSet{
		OSV: osv, OVAL: oval,
		Advisories: map[string][]Advisory{
			"linux": {{CVE: "CVE-2026-0001", SourcePackage: "linux", Status: "released", FixedVersion: "6.8.0-48.48", Source: "oval"}},
		},
	}
	res := Correlate(inv, feeds)
	noFindingForCVE(t, res, "CVE-2026-0001")
	for _, img := range []struct{ bin, ver string }{
		{"linux-image-6.8.0-45-generic", "6.8.0-45.45"},
		{"linux-image-6.8.0-50-generic", "6.8.0-50.51"},
	} {
		if !hasNonRunningImage(res, img.bin, img.ver) {
			t.Errorf("non-running image %s %s must be listed informationally: %+v", img.bin, img.ver, res.NonRunningKernelImages)
		}
	}
}

// TestDedupeConservativeWinsOnConflict confirms that when OSV and the CVE
// Tracker disagree for the same (CVE, pkg, version), the more conservative
// state wins and the conflict is recorded in ExposureDetail. Here a clean OSV
// reading (fix already installed) loses to the tracker's IGNORED_NO_FIX; by
// policy IgnoredNoFix also outranks VulnerableNoFix (see conservativeRank and
// TestTrackerIgnoredOutranksNeeded).
func TestDedupeConservativeWinsOnConflict(t *testing.T) {
	osv, oval := primaryUp()
	inv := inventory.Inventory{
		Release:  system.OSRelease{VersionCodename: "noble"},
		Packages: []dpkg.ResolvedPackage{{SourcePackage: "demo", SourceVersion: "2.0-1"}},
	}
	feeds := FeedSet{
		OSV: osv, OVAL: oval,
		Advisories: map[string][]Advisory{
			"demo": {
				// OSV: a fix is installed (would be NOT_EXPOSED).
				{CVE: "CVE-2026-9999", SourcePackage: "demo", Status: "released", FixedVersion: "1.0-1", Source: "osv"},
				// Tracker: Canonical decided not to fix (IGNORED_NO_FIX, still exposed).
				{CVE: "CVE-2026-9999", SourcePackage: "demo", Status: "ignored", Source: "cve-tracker"},
			},
		},
	}
	res := Correlate(inv, feeds)
	f := findingFor(t, res, "CVE-2026-9999", "demo", "2.0-1")
	if f.Exposure != IgnoredNoFix {
		t.Fatalf("exposure = %q, want IGNORED_NO_FIX (most conservative)", f.Exposure)
	}
	if len(f.Annotations) == 0 || f.Source == "" {
		t.Error("conflict should record detail and combined source")
	}
	if len(f.Annotations) == 0 || !contains(f.Annotations[0], "conflict") {
		t.Errorf("ExposureDetail %q should note the conflict", f.ExposureDetail)
	}
}

// TestCoverageGapOutage is the backlog's required coverage-gap test: with both
// primary feeds unavailable and no usable cache, a package whose only relevant
// CVE lives in those feeds yields a CoverageGap and a non-assessable result —
// never a clean/LOW reading.
func TestCoverageGapOutage(t *testing.T) {
	inv := inventory.Inventory{
		Release:  system.OSRelease{VersionCodename: "noble"},
		Packages: []dpkg.ResolvedPackage{{SourcePackage: "needrestart", SourceVersion: "3.6-7ubuntu4.5"}},
	}
	feeds := FeedSet{
		OSV:        SourceStatus{Available: false, Reason: "unavailable, no usable cache"},
		OVAL:       SourceStatus{Available: false, Reason: "unavailable, no usable cache"},
		Advisories: map[string][]Advisory{}, // the feed that carried the CVE is down
	}
	res := Correlate(inv, feeds)
	if res.Assessable {
		t.Fatal("total primary outage must not be assessable")
	}
	if len(res.Coverage) != 2 {
		t.Fatalf("want coverage gaps for osv and oval, got %+v", res.Coverage)
	}
	// A caller must never be able to read this as clean/LOW: no findings plus a
	// non-empty coverage set is the degraded/unavailable signal.
	if len(res.Findings) != 1 || res.Findings[0].Exposure != Unknown {
		t.Errorf("unresolved kernel should remain unknown: %+v", res.Findings)
	}
}

// TestPartialOutageRecordsGapButStaysAssessable confirms one primary feed down
// still records a gap (so the result can't read clean) while the other keeps
// the scan assessable.
func TestPartialOutageRecordsGapButStaysAssessable(t *testing.T) {
	inv := inventory.Inventory{
		Release:  system.OSRelease{VersionCodename: "noble"},
		Packages: []dpkg.ResolvedPackage{{SourcePackage: "needrestart", SourceVersion: "3.6-7ubuntu4.5"}},
	}
	feeds := FeedSet{
		OSV:  SourceStatus{Available: true},
		OVAL: SourceStatus{Available: false, Reason: "unavailable, no usable cache"},
		Advisories: map[string][]Advisory{
			"needrestart": {{CVE: "CVE-2026-124757", SourcePackage: "needrestart", Status: "released", FixedVersion: "3.6-7ubuntu4.6", Source: "osv"}},
		},
	}
	res := Correlate(inv, feeds)
	if res.Assessable {
		t.Error("one primary feed down must be unassessable")
	}
	if len(res.Coverage) != 1 || res.Coverage[0].Source != "oval" {
		t.Errorf("want a single oval coverage gap, got %+v", res.Coverage)
	}
}

// TestTrackerFailSoftFallsBackToPrimary confirms that when the tracker
// contributes nothing (unavailable/inconclusive), classification still
// resolves from OSV/OVAL alone.
func TestTrackerFailSoftFallsBackToPrimary(t *testing.T) {
	osv, oval := primaryUp()
	inv := inventory.Inventory{
		Release:  system.OSRelease{VersionCodename: "noble"},
		Packages: []dpkg.ResolvedPackage{{SourcePackage: "needrestart", SourceVersion: "3.6-7ubuntu4.5"}},
	}
	// No cve-tracker advisories present (tracker failed soft); only OSV.
	feeds := FeedSet{
		OSV: osv, OVAL: oval,
		Advisories: map[string][]Advisory{
			"needrestart": {{CVE: "CVE-2026-124757", SourcePackage: "needrestart", Status: "released", FixedVersion: "3.6-7ubuntu4.6", Source: "osv"}},
		},
	}
	res := Correlate(inv, feeds)
	f := findingFor(t, res, "CVE-2026-124757", "needrestart", "3.6-7ubuntu4.5")
	if f.Exposure != VulnerableFixAvailable {
		t.Errorf("exposure = %q, want VULNERABLE_FIX_AVAILABLE from primary feed alone", f.Exposure)
	}
}

// TestRemediationSeparateFromExposure confirms remediation is computed as its
// own field and degrades to UNKNOWN/NO_VERIFIED_PATH when Launchpad evidence
// is missing or inconclusive, and to REQUIRES_PRO on an ESM signal.
func TestRemediationSeparateFromExposure(t *testing.T) {
	osv, oval := primaryUp()
	base := func(adv []Advisory, rem map[string]RemediationEvidence) Result {
		inv := inventory.Inventory{
			Release:  system.OSRelease{VersionCodename: "noble"},
			Packages: []dpkg.ResolvedPackage{{SourcePackage: "needrestart", SourceVersion: "3.6-7ubuntu4.5"}},
		}
		return Correlate(inv, FeedSet{OSV: osv, OVAL: oval, Advisories: map[string][]Advisory{"needrestart": adv}, Remediation: rem})
	}

	relAdv := []Advisory{{CVE: "CVE-2026-124757", SourcePackage: "needrestart", Status: "released", FixedVersion: "3.6-7ubuntu4.6", Source: "osv"}}

	t.Run("no evidence => UNKNOWN", func(t *testing.T) {
		res := base(relAdv, nil)
		f := findingFor(t, res, "CVE-2026-124757", "needrestart", "3.6-7ubuntu4.5")
		if f.Remediation.Status != RemediationUnknown {
			t.Errorf("remediation = %q, want UNKNOWN when evidence not checked", f.Remediation.Status)
		}
	})

	t.Run("checked but inconclusive => NO_VERIFIED_PATH", func(t *testing.T) {
		rem := map[string]RemediationEvidence{"needrestart": {Checked: true, Published: []PublishedSource{
			{Version: "3.6-7ubuntu4.3", Pocket: "Updates", Status: "Published"}, // older than fix
		}}}
		res := base(relAdv, rem)
		f := findingFor(t, res, "CVE-2026-124757", "needrestart", "3.6-7ubuntu4.5")
		if f.Remediation.Status != RemediationNoVerifiedPath {
			t.Errorf("remediation = %q, want NO_VERIFIED_PATH", f.Remediation.Status)
		}
	})

	// AVAILABLE_APT needs host candidate evidence (apt-cache policy), which is
	// wired at the CLI layer; a Launchpad publication alone is not enough.
	t.Run("published in enabled pocket without host evidence => NO_VERIFIED_PATH", func(t *testing.T) {
		rem := map[string]RemediationEvidence{"needrestart": {Checked: true, Published: []PublishedSource{
			{Version: "3.6-7ubuntu4.6", Pocket: "Updates", Status: "Published"},
		}}}
		res := base(relAdv, rem)
		f := findingFor(t, res, "CVE-2026-124757", "needrestart", "3.6-7ubuntu4.5")
		if f.Remediation.Status != RemediationNoVerifiedPath {
			t.Errorf("remediation = %q, want NO_VERIFIED_PATH", f.Remediation.Status)
		}
	})

	t.Run("published only in disabled pocket => PUBLISHED_NOT_ENABLED", func(t *testing.T) {
		rem := map[string]RemediationEvidence{"needrestart": {Checked: true, Published: []PublishedSource{
			{Version: "3.6-7ubuntu4.6", Pocket: "Proposed", Status: "Published"},
		}}}
		res := base(relAdv, rem)
		f := findingFor(t, res, "CVE-2026-124757", "needrestart", "3.6-7ubuntu4.5")
		if f.Remediation.Status != RemediationPublishedNotEnabled {
			t.Errorf("remediation = %q, want PUBLISHED_NOT_ENABLED", f.Remediation.Status)
		}
	})

	t.Run("ESM ecosystem => REQUIRES_PRO", func(t *testing.T) {
		esm := []Advisory{{CVE: "CVE-2026-124757", SourcePackage: "needrestart", Status: "released", FixedVersion: "3.6-7ubuntu4.6+esm4", Source: "osv", Ecosystem: "Ubuntu:Pro:20.04:LTS", Availability: "Available with Ubuntu Pro: https://ubuntu.com/pro"}}
		rem := map[string]RemediationEvidence{"needrestart": {Checked: true}}
		res := base(esm, rem)
		f := findingFor(t, res, "CVE-2026-124757", "needrestart", "3.6-7ubuntu4.5")
		if f.Remediation.Status != RemediationRequiresPro {
			t.Errorf("remediation = %q, want REQUIRES_PRO", f.Remediation.Status)
		}
	})
}

// TestKernelUnresolvedIsUnknown confirms an unresolved running kernel yields
// an UNKNOWN finding and is never silently clean.
func TestKernelUnresolvedIsUnknown(t *testing.T) {
	osv, oval := primaryUp()
	inv := inventory.Inventory{
		Release: system.OSRelease{VersionCodename: "noble"},
		Kernel:  system.KernelInfo{Running: "6.8.0-45-generic"}, // ResolvedSourcePackage/Version empty
	}
	res := Correlate(inv, FeedSet{OSV: osv, OVAL: oval, Advisories: map[string][]Advisory{}})
	if len(res.Findings) != 1 || res.Findings[0].Exposure != Unknown {
		t.Fatalf("want a single UNKNOWN kernel finding, got %+v", res.Findings)
	}
}

func TestKernelUnmatchedRunningBinaryIsUnknown(t *testing.T) {
	// SYNTHETIC images share a source version but have different flavors.
	images := []dpkg.ResolvedPackage{
		{BinaryPackage: "linux-image-6.8.0-45-generic", SourcePackage: "linux", SourceVersion: "6.8.0-45.45"},
		{BinaryPackage: "linux-image-6.8.0-45-lowlatency", SourcePackage: "linux", SourceVersion: "6.8.0-45.45"},
	}
	osv, oval := primaryUp()
	for _, binary := range []string{"", "linux-image-6.8.0-46-generic", "linux-image-6.8.0-45-generic:amd64-wrong"} {
		t.Run(binary, func(t *testing.T) {
			inv := inventory.Inventory{Kernel: system.KernelInfo{Running: "6.8.0-45-generic", RunningBinaryPackage: binary, ResolvedSourcePackage: "linux", ResolvedSourceVersion: "6.8.0-45.46"}, Packages: images}
			// The empty and absent binary cases also exercise a matching source version.
			if binary != "linux-image-6.8.0-45-generic:amd64-wrong" {
				inv.Kernel.ResolvedSourceVersion = "6.8.0-45.45"
			}
			feeds := FeedSet{OSV: osv, OVAL: oval, Advisories: map[string][]Advisory{"linux-image-6.8.0-45-generic": {{CVE: "CVE-SYNTHETIC-0001", BinaryPackage: "linux-image-6.8.0-45-generic", Status: "needed"}}}}
			res := Correlate(inv, feeds)
			if len(res.Findings) != 1 || res.Findings[0].Exposure != Unknown || res.Findings[0].RebootRequired != nil || len(res.NonRunningKernelImages) != len(images) {
				t.Fatalf("expected one UNKNOWN and all images informational, got %+v", res)
			}
		})
	}
}

// TestKernelRebootRequired confirms RebootRequired is true when the running
// kernel is below the fix but a newer installed kernel already carries it.
func TestKernelRebootRequired(t *testing.T) {
	osv, oval := primaryUp()
	inv := inventory.Inventory{
		Release: system.OSRelease{VersionCodename: "noble"},
		Kernel: system.KernelInfo{
			Running:               "6.8.0-45-generic",
			RunningBinaryPackage:  "linux-image-6.8.0-45-generic",
			ResolvedSourcePackage: "linux",
			ResolvedSourceVersion: "6.8.0-45.45", // running, below fix
			LivepatchApplied:      nil,
		},
		Packages: []dpkg.ResolvedPackage{
			{BinaryPackage: "linux-image-6.8.0-45-generic", SourcePackage: "linux", SourceVersion: "6.8.0-45.45"},
			{BinaryPackage: "linux-image-6.8.0-50-generic", SourcePackage: "linux", SourceVersion: "6.8.0-50.51"}, // newer installed, carries fix
		},
	}
	feeds := FeedSet{OSV: osv, OVAL: oval, Advisories: map[string][]Advisory{
		"linux": {{CVE: "CVE-2026-0002", SourcePackage: "linux", Status: "released", FixedVersion: "6.8.0-48.48", Source: "oval"}},
	}}
	res := Correlate(inv, feeds)
	running := findingFor(t, res, "CVE-2026-0002", "linux", "6.8.0-45.45")
	if running.RebootRequired == nil || !*running.RebootRequired {
		t.Errorf("running kernel RebootRequired = %v, want true", running.RebootRequired)
	}
	if len(running.Annotations) == 0 || !contains(running.Annotations[0], "livepatch status unknown") {
		t.Errorf("expected livepatch-unknown note, got %q", running.ExposureDetail)
	}
}

// TestNonKernelRebootNil confirms a non-kernel finding leaves RebootRequired
// nil (not checked).
func TestNonKernelRebootNil(t *testing.T) {
	osv, oval := primaryUp()
	inv := inventory.Inventory{
		Release:  system.OSRelease{VersionCodename: "noble"},
		Packages: []dpkg.ResolvedPackage{{SourcePackage: "needrestart", SourceVersion: "3.6-7ubuntu4.5"}},
	}
	feeds := FeedSet{OSV: osv, OVAL: oval, Advisories: map[string][]Advisory{
		"needrestart": {{CVE: "CVE-2026-124757", SourcePackage: "needrestart", Status: "released", FixedVersion: "3.6-7ubuntu4.6", Source: "osv"}},
	}}
	res := Correlate(inv, feeds)
	f := findingFor(t, res, "CVE-2026-124757", "needrestart", "3.6-7ubuntu4.5")
	if f.RebootRequired != nil {
		t.Errorf("non-kernel RebootRequired = %v, want nil", f.RebootRequired)
	}
}

// TestKEVAndNVDEnrichment confirms KnownExploited and CVSSBaseScore are wired
// from the FeedSet, with KEV nil only when not checked.
func TestKEVAndNVDEnrichment(t *testing.T) {
	osv, oval := primaryUp()
	inv := inventory.Inventory{
		Release:  system.OSRelease{VersionCodename: "noble"},
		Packages: []dpkg.ResolvedPackage{{SourcePackage: "needrestart", SourceVersion: "3.6-7ubuntu4.5"}},
	}
	adv := map[string][]Advisory{"needrestart": {{CVE: "CVE-2026-124757", SourcePackage: "needrestart", Status: "released", FixedVersion: "3.6-7ubuntu4.6", Source: "osv"}}}

	t.Run("KEV not checked => nil", func(t *testing.T) {
		res := Correlate(inv, FeedSet{OSV: osv, OVAL: oval, Advisories: adv})
		f := findingFor(t, res, "CVE-2026-124757", "needrestart", "3.6-7ubuntu4.5")
		if f.KnownExploited != nil {
			t.Errorf("KnownExploited = %v, want nil when KEV not checked", f.KnownExploited)
		}
	})
	t.Run("KEV checked, not listed => false", func(t *testing.T) {
		res := Correlate(inv, FeedSet{OSV: osv, OVAL: oval, Advisories: adv, KEV: map[string]bool{}})
		f := findingFor(t, res, "CVE-2026-124757", "needrestart", "3.6-7ubuntu4.5")
		if f.KnownExploited == nil || *f.KnownExploited {
			t.Errorf("KnownExploited = %v, want false when checked and not listed", f.KnownExploited)
		}
	})
	t.Run("KEV listed => true; NVD score set", func(t *testing.T) {
		res := Correlate(inv, FeedSet{OSV: osv, OVAL: oval, Advisories: adv, KEV: map[string]bool{"CVE-2026-124757": true}, NVD: map[string]float64{"CVE-2026-124757": 7.8}})
		f := findingFor(t, res, "CVE-2026-124757", "needrestart", "3.6-7ubuntu4.5")
		if f.KnownExploited == nil || !*f.KnownExploited {
			t.Error("KnownExploited should be true")
		}
		if f.CVSSBaseScore == nil || *f.CVSSBaseScore != 7.8 {
			t.Errorf("CVSSBaseScore = %v, want 7.8", f.CVSSBaseScore)
		}
	})
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

var _ = boolPtr
