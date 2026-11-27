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

// Another kernel variant that shares the running ABI is neither merged into the
// running kernel component nor scored on its own: as a non-running installed
// image it is informational only (maintainer decision F7, docs/scoring.md
// §Running kernel is the only scored kernel image), while the running kernel's
// own finding is unaffected.
func TestKernelVariantSharingABIIsNotMerged(t *testing.T) {
	const ver = "6.8.0-147.147"
	pkgs := []dpkg.ResolvedPackage{
		{BinaryPackage: "linux-image-6.8.0-147-generic", BinaryVersion: ver, SourcePackage: "linux-signed", SourceVersion: ver},
		{BinaryPackage: "linux-headers-6.8.0-147", BinaryVersion: ver, SourcePackage: "linux", SourceVersion: ver},
		// A distinct lowlatency kernel image installed alongside the running
		// generic kernel: it shares the ABI but is a different variant. It must
		// not merge into the running kernel, and as a non-running image it is not
		// scored — only listed informationally.
		{BinaryPackage: "linux-image-6.8.0-147-lowlatency", BinaryVersion: ver, SourcePackage: "linux-lowlatency", SourceVersion: ver},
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
	// The lowlatency image is not scored at its own version; it is informational.
	for _, f := range res.Findings {
		if f.SourcePackage == "linux-lowlatency" {
			t.Errorf("non-running lowlatency image must not be scored, got %+v", f)
		}
	}
	if !hasNonRunningImage(res, "linux-image-6.8.0-147-lowlatency", ver) {
		t.Errorf("non-running lowlatency image must be listed informationally: %+v", res.NonRunningKernelImages)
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

// A clean package reading must not hide a true kernel branch of the same
// definition when that branch cannot be projected (negation): the definition
// leaves a gap whether the package is absent or installed and fixed.
func TestOVALCleanPackageDoesNotHideTrueBranch(t *testing.T) {
	m := synthKernelModel(nil)
	addPkgTest(m, "b-lt", "pkg-b", "0:2.0-2")
	m.Definitions["def-neg"] = &OVALDefinition{ID: "def-neg", Class: "vulnerability", CVEs: []string{"CVE-SYNTHETIC-0206"}, Criteria: or(and(crit("is-generic"), crit("abi-lt-149")), and(crit("b-lt"), &OVALNode{Kind: "criterion", TestRef: "is-generic", Negate: true}))}
	fixed := dpkg.ResolvedPackage{BinaryPackage: "pkg-b", BinaryVersion: "2.0-2", SourcePackage: "pkg-b", SourceVersion: "2.0-2"}
	for name, inv := range map[string]inventory.Inventory{
		"package absent":          pkgInv("6.8.0-147-generic"),
		"package installed fixed": pkgInv("6.8.0-147-generic", fixed),
	} {
		t.Run(name, func(t *testing.T) {
			res := Correlate(inv, FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m})
			if res.Assessable {
				t.Fatalf("a true, unexplained definition must not be assessable: %+v", res)
			}
		})
	}
}

// NOT(AND(a, b)) is true when both package tests are false; the readings
// under the negation are uncertain, never clean.
func TestOVALNegatedAndIsNotClean(t *testing.T) {
	m := synthKernelModel(nil)
	addPkgTest(m, "a-lt", "pkg-a", "0:1.0-2")
	addPkgTest(m, "b-lt", "pkg-b", "0:2.0-2")
	m.Definitions["def-nand"] = &OVALDefinition{ID: "def-nand", Class: "vulnerability", CVEs: []string{"CVE-SYNTHETIC-0207"}, Criteria: &OVALNode{Kind: "criteria", Operator: "AND", Negate: true, Children: []*OVALNode{crit("a-lt"), crit("b-lt")}}}
	inv := pkgInv("6.8.0-147-generic",
		dpkg.ResolvedPackage{BinaryPackage: "pkg-a", BinaryVersion: "1.0-2", SourcePackage: "pkg-a", SourceVersion: "1.0-2"},
		dpkg.ResolvedPackage{BinaryPackage: "pkg-b", BinaryVersion: "2.0-2", SourcePackage: "pkg-b", SourceVersion: "2.0-2"})
	if got := m.eval(m.Definitions["def-nand"].Criteria, inv, map[string]bool{}, 0); got != ovalTrue {
		t.Fatalf("precondition: definition should be true, got %v", got)
	}
	res := Correlate(inv, FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m})
	for _, pkg := range []string{"pkg-a", "pkg-b"} {
		ver := map[string]string{"pkg-a": "1.0-2", "pkg-b": "2.0-2"}[pkg]
		if f := findingFor(t, res, "CVE-SYNTHETIC-0207", pkg, ver); f.Exposure == NotExposed {
			t.Errorf("%s: a reading under a negation must not be clean: %+v", pkg, f)
		}
	}
}

// Two package definitions for one CVE with different thresholds: the fixed
// version is the one that clears both, whichever definition ID carries it.
func TestOVALPackageFixedVersionClearsEveryDefinition(t *testing.T) {
	for _, ids := range [][2]string{{"def-a", "def-b"}, {"def-b", "def-a"}} {
		m := synthKernelModel(nil)
		addPkgTest(m, "a-lt-2", "pkg-a", "0:1.0-2")
		addPkgTest(m, "a-lt-3", "pkg-a", "0:1.0-3")
		m.Definitions[ids[0]] = &OVALDefinition{ID: ids[0], Class: "vulnerability", CVEs: []string{"CVE-SYNTHETIC-0208"}, Criteria: crit("a-lt-2")}
		m.Definitions[ids[1]] = &OVALDefinition{ID: ids[1], Class: "vulnerability", CVEs: []string{"CVE-SYNTHETIC-0208"}, Criteria: crit("a-lt-3")}
		inv := pkgInv("6.8.0-147-generic", dpkg.ResolvedPackage{BinaryPackage: "pkg-a", BinaryVersion: "1.0-1", SourcePackage: "pkg-a", SourceVersion: "1.0-1"})
		f := findingFor(t, Correlate(inv, FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m}), "CVE-SYNTHETIC-0208", "pkg-a", "1.0-1")
		if f.FixedVersion != "0:1.0-3" {
			t.Fatalf("order %v: FixedVersion = %q, want 0:1.0-3", ids, f.FixedVersion)
		}
	}
}

// An unresolved OVAL kernel fix alongside an OSV fixed version: neither the
// reboot nor a publication may be verified from the OSV version alone, both
// for the same source and after merging linux with linux-signed.
func TestKernelUnresolvedVetoesOSVVersion(t *testing.T) {
	for _, osvSrc := range []string{"linux-signed", "linux"} {
		t.Run(osvSrc, func(t *testing.T) {
			m := synthKernelModel(map[string]*OVALNode{"def-a": and(crit("is-generic"), crit("abi-lt-raw-1:6.8.0-149"))}, "1:6.8.0-149")
			pkgs := []dpkg.ResolvedPackage{
				{BinaryPackage: "linux-headers-6.8.0-147", BinaryVersion: "6.8.0-147.147", SourcePackage: "linux", SourceVersion: "6.8.0-147.147"},
				synthImage("6.8.0-147-generic"),
			}
			inv := synthKernelInv("6.8.0-147-generic", "linux-image-6.8.0-149-generic", pkgs...)
			feeds := FeedSet{
				OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m,
				Advisories:  map[string][]Advisory{osvSrc: {{CVE: "CVE-SYNTHETIC-0100", SourcePackage: osvSrc, Status: "released", FixedVersion: "6.8.0-149.149", Source: "osv"}}},
				Remediation: map[string]RemediationEvidence{"linux-signed": {Checked: true, Published: []PublishedSource{{Version: "6.8.0-149.149", Pocket: "Proposed", Status: "Published"}}}},
			}
			f := findingFor(t, Correlate(inv, feeds), "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
			if f.Exposure != VulnerableFixAvailable || f.RebootRequired != nil {
				t.Fatalf("exposure %s, reboot %s; want fix available, nil", f.Exposure, fmtBoolPtr(f.RebootRequired))
			}
			if f.Remediation.Status == RemediationPublishedNotEnabled || !strings.Contains(f.Remediation.Detail, "kernel fix ABI could not be determined") {
				t.Errorf("remediation = %+v", f.Remediation)
			}
		})
	}
}

// A uname os_release pattern outside the supported grammar (here: one that
// matches a single ABI exactly) makes the fix analysis unsupported.
func TestKernelFixABIRejectsABIDependentUname(t *testing.T) {
	m := synthKernelModel(nil)
	m.States["exact-150"] = OVALState{UnameFields: []OVALUnameField{{Name: "os_release", Operation: "pattern match", Value: `^6\.8\.0-150-generic$`}}}
	m.Tests["is-150"] = OVALTest{Kind: "uname_test", ObjectRef: "uname", StateRefs: []string{"exact-150"}}
	m.States["grammar-generic"] = OVALState{UnameFields: []OVALUnameField{{Name: "os_release", Operation: "pattern match", Value: `6\.8\.0\-\d+(\-generic|\-generic\-64k)`}}}
	m.Tests["is-generic-real"] = OVALTest{Kind: "uname_test", ObjectRef: "uname", StateRefs: []string{"grammar-generic"}}
	inv := synthKernelInv("6.8.0-147-generic", "")
	if _, res := m.kernelFixABI(or(crit("abi-lt-149"), crit("is-150")), inv); res != kernelFixUnsupported {
		t.Errorf("ABI-dependent uname pattern: res = %v, want unsupported", res)
	}
	if abi, res := m.kernelFixABI(and(crit("is-generic-real"), crit("abi-lt-149")), inv); res != kernelFixFound || abi != "0:6.8.0-149" {
		t.Errorf("real-shape pattern: (%q, %v), want found 0:6.8.0-149", abi, res)
	}
}

// HWE series: a definition with thresholds for 6.8.0 and 6.14.0 (both shapes
// occur in the noble feed). The fix is claimed only within the running 6.8.0
// series: a 6.14.0 image, ahead in Debian order but still vulnerable to the
// 6.14.0 branch, is neither a reboot target nor a publication of the fix.
func TestKernelFixABIStaysInRunningSeries(t *testing.T) {
	m := synthKernelModel(nil, "0:6.14.0-35")
	m.States["flavor-generic-614"] = OVALState{UnameFields: []OVALUnameField{{Name: "os_release", Operation: "pattern match", Value: `6\.14\.0\-\d+(\-generic|\-generic\-64k)`}}}
	m.Tests["is-generic-614"] = OVALTest{Kind: "uname_test", ObjectRef: "uname", StateRefs: []string{"flavor-generic-614"}}
	m.Definitions["def-hwe"] = &OVALDefinition{ID: "def-hwe", Class: "vulnerability", CVEs: []string{"CVE-SYNTHETIC-0100"}, Criteria: or(
		and(crit("is-generic"), crit("abi-lt-149")),
		and(crit("is-generic-614"), crit("abi-lt-raw-0:6.14.0-35")),
	)}
	hwe := dpkg.ResolvedPackage{BinaryPackage: "linux-image-6.14.0-34-generic", BinaryVersion: "6.14.0-34.34", SourcePackage: "linux-signed-hwe-6.14", SourceVersion: "6.14.0-34.34"}
	inv := synthKernelInv("6.8.0-147-generic", "linux-image-6.8.0-147-generic", hwe)
	feeds := FeedSet{
		OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m,
		Remediation: map[string]RemediationEvidence{"linux-signed": {Checked: true, Published: []PublishedSource{{Version: "6.14.0-34.34", Pocket: "Updates", Status: "Published"}}}},
	}
	f := findingFor(t, Correlate(inv, feeds), "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
	if f.FixedKernelABI != "0:6.8.0-149" {
		t.Fatalf("FixedKernelABI = %q, want 0:6.8.0-149", f.FixedKernelABI)
	}
	if f.RebootRequired == nil || *f.RebootRequired {
		t.Errorf("RebootRequired = %s, want false (the 6.14 image is another series)", fmtBoolPtr(f.RebootRequired))
	}
	if strings.Contains(f.Remediation.Detail, "publication found") {
		t.Errorf("a 6.14 publication must not count as the 6.8 fix: %+v", f.Remediation)
	}
}

// A source fixed version is only evidence for images of the running kernel's
// own variant and series.
func TestRebootVersionFixNeedsSameVariantImage(t *testing.T) {
	hwe := dpkg.ResolvedPackage{BinaryPackage: "linux-image-6.14.0-34-generic", BinaryVersion: "6.14.0-34.34", SourcePackage: "linux-signed-hwe-6.14", SourceVersion: "6.14.0-34.34"}
	inv := synthKernelInv("6.8.0-147-generic", "linux-image-6.8.0-147-generic", hwe)
	if got := rebootRequiredForFix(fixTarget{version: "6.8.0-149.149"}, inv); got == nil || *got {
		t.Fatalf("RebootRequired = %s, want false", fmtBoolPtr(got))
	}
}

// A Pro fix that reaches the ABI but not the consolidated fixed version does
// not establish REQUIRES_PRO.
func TestProFixMustReachConsolidatedVersion(t *testing.T) {
	target := fixTarget{version: "6.8.0-149.150", kernelABI: "0:6.8.0-149"}
	pro := []candidate{{adv: Advisory{Source: "osv", Ecosystem: "Ubuntu:Pro:24.04:LTS", FixedVersion: "6.8.0-149.149+esm1"}, cls: classification{state: VulnerableFixAvailable}}}
	if got := remediationFor(VulnerableFixAvailable, target, pro, RemediationEvidence{Checked: true}); got.Status == RemediationRequiresPro {
		t.Errorf("remediation = %+v", got)
	}
	group := []Finding{{Exposure: VulnerableFixAvailable, FixedVersion: "6.8.0-149.149+esm1", Remediation: Remediation{Status: RemediationRequiresPro}}}
	if sameStatePro(group, VulnerableFixAvailable, target) {
		t.Error("merged Pro gate kept below the consolidated version")
	}
}

// Shapes that pass a loose check but can change truth with the ABI are
// unsupported: an extra alternation after a valid prefix, and a capture other
// than the feed's.
func TestKernelFixABIStrictShape(t *testing.T) {
	inv := synthKernelInv("6.8.0-147-generic", "")
	m := synthKernelModel(nil)
	m.States["alt"] = OVALState{UnameFields: []OVALUnameField{{Name: "os_release", Operation: "pattern match", Value: `6\.8\.0\-\d+(\-lowlatency)|^6\.8\.0\-150\-generic$`}}}
	m.Tests["is-alt"] = OVALTest{Kind: "uname_test", ObjectRef: "uname", StateRefs: []string{"alt"}}
	if _, res := m.kernelFixABI(or(crit("abi-lt-149"), crit("is-alt")), inv); res != kernelFixUnsupported {
		t.Errorf("suffix alternation: res = %v, want unsupported", res)
	}

	m = synthKernelModel(nil)
	lv := m.LocalVariables["kver"]
	lv.Pattern = `^([0-9.]+-(?:14[79]|15))0?-[\w-]+$`
	m.LocalVariables["kver"] = lv
	if _, res := m.kernelFixABI(and(crit("is-generic"), crit("abi-lt-149")), inv); res != kernelFixUnsupported {
		t.Errorf("non-feed capture: res = %v, want unsupported", res)
	}

	// A flavor branch that is true at every ABI next to an unrepresentable
	// threshold: no fix is claimed, the reading is UNKNOWN.
	m = synthKernelModel(map[string]*OVALNode{"def-a": or(crit("is-generic"), crit("abi-lt-raw-1:6.8.0-149"))}, "1:6.8.0-149")
	f := findingFor(t, Correlate(inv, FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m}), "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
	if f.Exposure != Unknown || f.FixedKernelABI != "" {
		t.Errorf("exposure %s, ABI %q; want UNKNOWN without ABI", f.Exposure, f.FixedKernelABI)
	}
}

// A Pro reading in a losing state (its fix already installed) does not make
// the winning no-fix reading REQUIRES_PRO.
func TestProFromLosingStateDoesNotGate(t *testing.T) {
	m := synthKernelModel(map[string]*OVALNode{"def-a": or(crit("is-generic"), crit("abi-lt-149"))})
	img := synthImage("6.8.0-147-generic")
	inv := synthKernelInv("6.8.0-147-generic", "", img)
	feeds := FeedSet{
		OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m,
		Advisories:  map[string][]Advisory{"linux-signed": {{CVE: "CVE-SYNTHETIC-0100", SourcePackage: "linux-signed", Status: "released", FixedVersion: "6.8.0-140.140+esm1", Source: "osv", Ecosystem: "Ubuntu:Pro:24.04:LTS"}}},
		Remediation: map[string]RemediationEvidence{"linux-signed": {Checked: true}},
	}
	f := findingFor(t, Correlate(inv, feeds), "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
	if f.Exposure != VulnerableNoFix || f.Remediation.Status == RemediationRequiresPro {
		t.Fatalf("exposure %s, remediation %+v", f.Exposure, f.Remediation)
	}
}

// A standard-pocket publication that reaches the target contradicts a
// Pro-only gate, for one source and after the kernel component merge.
func TestStandardPublicationOverridesPro(t *testing.T) {
	target := fixTarget{version: "6.8.0-149.149"}
	pro := []candidate{{adv: Advisory{Source: "osv", Ecosystem: "Ubuntu:Pro:24.04:LTS", FixedVersion: "6.8.0-149.149"}, cls: classification{state: VulnerableFixAvailable}}}
	ev := RemediationEvidence{Checked: true, Published: []PublishedSource{{Version: "6.8.0-149.149", Pocket: "Security", Status: "Published"}}}
	if got := remediationFor(VulnerableFixAvailable, target, pro, ev); got.Status == RemediationRequiresPro {
		t.Errorf("single source: %+v", got)
	}

	m := synthKernelModel(map[string]*OVALNode{"def-a": and(crit("is-generic"), crit("abi-lt-149"))})
	pkgs := []dpkg.ResolvedPackage{{BinaryPackage: "linux-headers-6.8.0-147", BinaryVersion: "6.8.0-147.147", SourcePackage: "linux", SourceVersion: "6.8.0-147.147"}, synthImage("6.8.0-147-generic")}
	inv := synthKernelInv("6.8.0-147-generic", "", pkgs...)
	feeds := FeedSet{
		OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m,
		Advisories:  map[string][]Advisory{"linux": {{CVE: "CVE-SYNTHETIC-0100", SourcePackage: "linux", Status: "released", FixedVersion: "6.8.0-149.149", Source: "osv", Ecosystem: "Ubuntu:Pro:24.04:LTS"}}},
		Remediation: map[string]RemediationEvidence{"linux-signed": ev},
	}
	f := findingFor(t, Correlate(inv, feeds), "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
	if f.Remediation.Status == RemediationRequiresPro {
		t.Errorf("after merge: %+v", f.Remediation)
	}
}

// An OVAL kernel definition that evaluates unknown blocks verification of a
// fix ABI another definition resolved for the same CVE.
func TestUnknownKernelEvaluationVetoesABI(t *testing.T) {
	m := synthKernelModel(map[string]*OVALNode{
		"def-a": and(crit("is-generic"), crit("abi-lt-149")),
		"def-b": and(crit("is-generic"), crit("abi-lt-raw-0:6.8.0_150")),
	}, "0:6.8.0_150")
	inv := synthKernelInv("6.8.0-147-generic", "linux-image-6.8.0-149-generic")
	f := findingFor(t, Correlate(inv, FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m}), "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
	if f.FixedKernelABI != "" || f.RebootRequired != nil {
		t.Fatalf("ABI %q, reboot %s; want no ABI and nil", f.FixedKernelABI, fmtBoolPtr(f.RebootRequired))
	}
}

// Filters isolated: an image of the same series and flavor from another
// variant, and a definition whose only threshold belongs to another series.
func TestKernelVariantAndSeriesFiltersIsolated(t *testing.T) {
	other := dpkg.ResolvedPackage{BinaryPackage: "linux-image-6.8.0-149-generic", BinaryVersion: "6.8.0-149.149", SourcePackage: "linux-signed-oem-6.8", SourceVersion: "6.8.0-149.149"}
	inv := synthKernelInv("6.8.0-147-generic", "linux-image-6.8.0-147-generic", other)
	if got := rebootRequiredForFix(fixTarget{version: "6.8.0-149.149", kernelABI: "0:6.8.0-149"}, inv); got == nil || *got {
		t.Errorf("other-variant image: RebootRequired = %s, want false", fmtBoolPtr(got))
	}

	m := synthKernelModel(nil, "0:6.14.0-35")
	m.Definitions["def-614"] = &OVALDefinition{ID: "def-614", Class: "vulnerability", CVEs: []string{"CVE-SYNTHETIC-0100"}, Criteria: and(crit("is-generic"), crit("abi-lt-raw-0:6.14.0-35"))}
	f := findingFor(t, Correlate(synthKernelInv("6.8.0-147-generic", ""), FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m}), "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
	if f.FixedKernelABI != "" || f.Exposure != VulnerableNoFix {
		t.Errorf("other-series threshold only: exposure %s, ABI %q; want VULNERABLE_NO_FIX without ABI", f.Exposure, f.FixedKernelABI)
	}
}

// The merge keeps the winner's target unchanged and the winner ("linux",
// first by name) already carries REQUIRES_PRO; the running kernel's own
// standard publication must still override it.
func TestStandardPublicationOverridesProWithUnchangedTarget(t *testing.T) {
	pkgs := []dpkg.ResolvedPackage{{BinaryPackage: "linux-headers-6.8.0-147", BinaryVersion: "6.8.0-147.147", SourcePackage: "linux", SourceVersion: "6.8.0-147.147"}, synthImage("6.8.0-147-generic")}
	inv := synthKernelInv("6.8.0-147-generic", "", pkgs...)
	feeds := FeedSet{
		OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true},
		Advisories: map[string][]Advisory{
			"linux":        {{CVE: "CVE-SYNTHETIC-0100", SourcePackage: "linux", Status: "released", FixedVersion: "6.8.0-149.149", Source: "osv", Ecosystem: "Ubuntu:Pro:24.04:LTS"}},
			"linux-signed": {{CVE: "CVE-SYNTHETIC-0100", SourcePackage: "linux-signed", Status: "released", FixedVersion: "6.8.0-149.149", Source: "osv", Ecosystem: "Ubuntu:24.04:LTS"}},
		},
		Remediation: map[string]RemediationEvidence{
			"linux":        {Checked: true},
			"linux-signed": {Checked: true, Published: []PublishedSource{{Version: "6.8.0-149.149", Pocket: "Security", Status: "Published"}}},
		},
	}
	f := findingFor(t, Correlate(inv, feeds), "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
	if f.Remediation.Status != RemediationNoVerifiedPath || f.Remediation.Detail != "publication found; host candidate not verified" {
		t.Fatalf("remediation = %+v, want NO_VERIFIED_PATH from the standard publication", f.Remediation)
	}
}
