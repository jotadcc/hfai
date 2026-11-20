package correlate

// Every model, inventory and advisory in this file is SYNTHETIC: package
// names (pkg-a, pkg-b), versions and CVE IDs (CVE-SYNTHETIC-*) are test
// constructions. Kernel source names mirror real Ubuntu naming so the
// variant logic runs as it does on a real host.

import (
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

// addPkgTest adds a dpkginfo "less than" test for one binary package.
func addPkgTest(m *OVALModel, id, pkg, fixed string) {
	m.Objects["obj-"+id] = OVALObject{Kind: "dpkginfo_object", Name: pkg}
	m.States["st-"+id] = OVALState{Operation: "less than", EVR: fixed}
	m.Tests[id] = OVALTest{Kind: "dpkginfo_test", ObjectRef: "obj-" + id, StateRefs: []string{"st-" + id}}
}

func pkgInv(running string, pkgs ...dpkg.ResolvedPackage) inventory.Inventory {
	inv := synthKernelInv(running, "", pkgs...)
	return inv
}

// An AND that requires two packages cannot flag the first when the second is
// absent: the definition is false for this host.
func TestOVALAndRequiresEverySibling(t *testing.T) {
	m := synthKernelModel(nil)
	addPkgTest(m, "a-lt", "pkg-a", "0:1.0-2")
	addPkgTest(m, "b-lt", "pkg-b", "0:2.0-2")
	m.Definitions["def-and"] = &OVALDefinition{ID: "def-and", Class: "vulnerability", CVEs: []string{"CVE-SYNTHETIC-0200"}, Criteria: and(crit("a-lt"), crit("b-lt"))}

	inv := pkgInv("6.8.0-147-generic", dpkg.ResolvedPackage{BinaryPackage: "pkg-a", BinaryVersion: "1.0-1", SourcePackage: "pkg-a", SourceVersion: "1.0-1"})
	if got := m.eval(m.Definitions["def-and"].Criteria, inv, map[string]bool{}, 0); got != ovalFalse {
		t.Fatalf("precondition: definition should be false, got %v", got)
	}
	res := Correlate(inv, FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m})
	f := findingFor(t, res, "CVE-SYNTHETIC-0200", "pkg-a", "1.0-1")
	if f.Exposure != NotExposed {
		t.Fatalf("pkg-a exposure = %s, want NOT_EXPOSED (pkg-b is absent)", f.Exposure)
	}

	// With both installed and vulnerable, pkg-a is flagged with its own fix.
	inv.Packages = append(inv.Packages, dpkg.ResolvedPackage{BinaryPackage: "pkg-b", BinaryVersion: "2.0-1", SourcePackage: "pkg-b", SourceVersion: "2.0-1"})
	res = Correlate(inv, FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m})
	f = findingFor(t, res, "CVE-SYNTHETIC-0200", "pkg-a", "1.0-1")
	if f.Exposure != VulnerableFixAvailable || f.FixedVersion != "0:1.0-2" {
		t.Fatalf("pkg-a: exposure %s, fixed %q", f.Exposure, f.FixedVersion)
	}
}

// A mixed kernel/package definition whose kernel branch is true and whose
// package is absent (the shape of real noble definitions such as
// "OR(bluez… installed, is kernel X running…)") is a running-kernel finding,
// not something that vanishes or blocks assessment.
func TestOVALMixedDefinitionKernelBranch(t *testing.T) {
	m := synthKernelModel(nil)
	addPkgTest(m, "b-lt", "pkg-b", "0:2.0-2")
	m.Tests["b-any"] = OVALTest{Kind: "dpkginfo_test", ObjectRef: "obj-b-lt"}
	m.Definitions["def-mixed-fix"] = &OVALDefinition{ID: "def-mixed-fix", Class: "vulnerability", CVEs: []string{"CVE-SYNTHETIC-0201"}, Criteria: or(and(crit("is-generic"), crit("abi-lt-149")), crit("b-lt"))}
	m.Definitions["def-mixed-nofix"] = &OVALDefinition{ID: "def-mixed-nofix", Class: "vulnerability", CVEs: []string{"CVE-SYNTHETIC-0204"}, Criteria: or(crit("b-any"), crit("is-generic"))}

	res := Correlate(pkgInv("6.8.0-147-generic"), FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m})
	if !res.Assessable || len(res.Coverage) != 0 {
		t.Fatalf("kernel-branch definitions must be attributed, not gaps: %+v", res.Coverage)
	}
	if f := findingFor(t, res, "CVE-SYNTHETIC-0201", "linux-signed", "6.8.0-147.147"); f.Exposure != VulnerableFixAvailable || f.FixedKernelABI != "0:6.8.0-149" {
		t.Errorf("mixed with fix: exposure %s, ABI %q", f.Exposure, f.FixedKernelABI)
	}
	if f := findingFor(t, res, "CVE-SYNTHETIC-0204", "linux-signed", "6.8.0-147.147"); f.Exposure != VulnerableNoFix {
		t.Errorf("mixed without fix: exposure %s", f.Exposure)
	}

	// A different running flavor makes the kernel branches false: no finding.
	res = Correlate(pkgInv("6.8.0-147-lowlatency"), FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m})
	for _, f := range res.Findings {
		if f.CVE == "CVE-SYNTHETIC-0201" || f.CVE == "CVE-SYNTHETIC-0204" {
			t.Errorf("unexpected finding for another flavor: %+v", f)
		}
	}
}

// A mixed definition that cannot be projected safely (negation) and is true
// with no package attribution still leaves a gap.
func TestOVALUnprojectableTrueDefinitionLeavesGap(t *testing.T) {
	m := synthKernelModel(nil)
	addPkgTest(m, "b-lt", "pkg-b", "0:2.0-2")
	m.Definitions["def-neg"] = &OVALDefinition{ID: "def-neg", Class: "vulnerability", CVEs: []string{"CVE-SYNTHETIC-0205"}, Criteria: or(&OVALNode{Kind: "criterion", TestRef: "is-lowlatency", Negate: true}, crit("b-lt"))}
	res := Correlate(pkgInv("6.8.0-147-generic"), FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m})
	found := false
	for _, g := range res.Coverage {
		if strings.Contains(g.Reason, "unattributed true definition def-neg") {
			found = true
		}
	}
	if res.Assessable || !found {
		t.Fatalf("want an unattributed-true gap: %+v", res.Coverage)
	}
}

// Another kernel variant that shares the running ABI is not merged into the
// running kernel component.
func TestKernelVariantSharingABIIsNotMerged(t *testing.T) {
	const ver = "6.8.0-147.147"
	pkgs := []dpkg.ResolvedPackage{
		{BinaryPackage: "linux-image-6.8.0-147-generic", BinaryVersion: ver, SourcePackage: "linux-signed", SourceVersion: ver},
		{BinaryPackage: "linux-headers-6.8.0-147", BinaryVersion: ver, SourcePackage: "linux", SourceVersion: ver},
		{BinaryPackage: "linux-lowlatency-headers-6.8.0-147", BinaryVersion: ver, SourcePackage: "linux-lowlatency", SourceVersion: ver},
	}
	inv := inventory.Inventory{Release: system.OSRelease{VersionCodename: "noble"}, Arch: "amd64", Packages: pkgs, Kernel: dpkg.ResolveKernel("6.8.0-147-generic", pkgs)}
	adv := map[string][]Advisory{
		"linux":            {{CVE: "CVE-SYNTHETIC-0202", SourcePackage: "linux", Status: "released", FixedVersion: "6.8.0-149.149", Source: "osv"}},
		"linux-lowlatency": {{CVE: "CVE-SYNTHETIC-0202", SourcePackage: "linux-lowlatency", Status: "needed", Source: "osv"}},
	}
	res := Correlate(inv, FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, Advisories: adv})
	running := findingFor(t, res, "CVE-SYNTHETIC-0202", "linux-signed", ver)
	if running.Exposure != VulnerableFixAvailable {
		t.Errorf("running kernel exposure = %s, want VULNERABLE_FIX_AVAILABLE (lowlatency must not merge in)", running.Exposure)
	}
	if ll := findingFor(t, res, "CVE-SYNTHETIC-0202", "linux-lowlatency", ver); ll.Exposure != VulnerableNoFix {
		t.Errorf("lowlatency exposure = %s, want VULNERABLE_NO_FIX", ll.Exposure)
	}
}

func TestKernelVariant(t *testing.T) {
	for in, want := range map[string]string{
		"linux": "linux", "linux-signed": "linux", "linux-meta": "linux",
		"linux-signed-hwe-6.8": "linux-hwe-6.8", "linux-meta-hwe-6.8": "linux-hwe-6.8", "linux-hwe-6.8": "linux-hwe-6.8",
		"linux-aws": "linux-aws", "linux-signed-aws": "linux-aws", "linux-lowlatency": "linux-lowlatency",
	} {
		if got := kernelVariant(in); got != want {
			t.Errorf("kernelVariant(%q) = %q, want %q", in, got, want)
		}
	}
}

// A Pro ecosystem record with no fixed version is not evidence that Pro
// gates a fix.
func TestProWithoutFixIsNotRequiresPro(t *testing.T) {
	inv := inventory.Inventory{Release: system.OSRelease{VersionCodename: "noble"}, Packages: []dpkg.ResolvedPackage{{SourcePackage: "pkg-a", SourceVersion: "1.0-1"}}}
	adv := map[string][]Advisory{"pkg-a": {{CVE: "CVE-SYNTHETIC-0203", SourcePackage: "pkg-a", Status: "needed", Source: "osv", Ecosystem: "Ubuntu:Pro:24.04:LTS", Availability: "Available with Ubuntu Pro"}}}
	res := Correlate(inv, FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, Advisories: adv, Remediation: map[string]RemediationEvidence{"pkg-a": {Checked: true}}})
	f := findingFor(t, res, "CVE-SYNTHETIC-0203", "pkg-a", "1.0-1")
	if f.Exposure != VulnerableNoFix || f.Remediation.Status == RemediationRequiresPro {
		t.Fatalf("exposure %s, remediation %+v", f.Exposure, f.Remediation)
	}
}
