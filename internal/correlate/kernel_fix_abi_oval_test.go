package correlate

// Every OVAL model, inventory and advisory in this file is SYNTHETIC. The
// model reproduces the shape of the real noble kernel definitions: uname
// flavor tests with os_release patterns written like the feed's (e.g.
// `6\.8\.0\-\d+(\-generic|\-generic\-64k)`), and variable_tests against a
// local_variable that captures the ABI from uname os_release with literal
// "0:". The thresholds, CVE IDs (CVE-SYNTHETIC-*) and versions are test
// constructions, not captures.

import (
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

// synthKernelModel builds a model with the tests "is-generic" (uname flavor),
// "abi-lt-148", "abi-lt-149" (variable tests) plus any extra raw thresholds
// as "abi-lt-raw-<value>", and one vulnerability definition per entry in defs.
func synthKernelModel(defs map[string]*OVALNode, extra ...string) *OVALModel {
	m := &OVALModel{
		Codename:    "noble",
		Definitions: map[string]*OVALDefinition{},
		Tests: map[string]OVALTest{
			"is-generic":    {Kind: "uname_test", ObjectRef: "uname", StateRefs: []string{"flavor-generic"}},
			"is-lowlatency": {Kind: "uname_test", ObjectRef: "uname", StateRefs: []string{"flavor-lowlatency"}},
		},
		Objects: map[string]OVALObject{
			"uname":  {Kind: "uname_object"},
			"varobj": {Kind: "variable_object", VarRef: "kver"},
		},
		States: map[string]OVALState{
			"flavor-generic":    {UnameFields: []OVALUnameField{{Name: "os_release", Operation: "pattern match", Value: `6\.8\.0\-\d+(\-generic|\-generic\-64k)`}}},
			"flavor-lowlatency": {UnameFields: []OVALUnameField{{Name: "os_release", Operation: "pattern match", Value: `6\.8\.0\-\d+(\-lowlatency|\-lowlatency\-64k)`}}},
		},
		LocalVariables: map[string]OVALLocalVariable{
			"kver": {Literal: "0:", Pattern: `^([\d|\.]+-\d+)[-|\w]+$`, ObjectRef: "uname", ItemField: "os_release", Datatype: "debian_evr_string", Supported: true},
		},
	}
	add := func(id, value string) {
		m.States["st-"+id] = OVALState{Operation: "less than", Datatype: "debian_evr_string", Value: value}
		m.Tests[id] = OVALTest{Kind: "variable_test", ObjectRef: "varobj", StateRefs: []string{"st-" + id}}
	}
	add("abi-lt-148", "0:6.8.0-148")
	add("abi-lt-149", "0:6.8.0-149")
	for _, v := range extra {
		add("abi-lt-raw-"+v, v)
	}
	for id, crit := range defs {
		m.Definitions[id] = &OVALDefinition{ID: id, Class: "vulnerability", CVEs: []string{"CVE-SYNTHETIC-0100"}, Priority: "high", Criteria: crit}
	}
	return m
}

func crit(test string) *OVALNode { return &OVALNode{Kind: "criterion", TestRef: test} }
func and(c ...*OVALNode) *OVALNode {
	return &OVALNode{Kind: "criteria", Operator: "AND", Children: c}
}
func or(c ...*OVALNode) *OVALNode { return &OVALNode{Kind: "criteria", Operator: "OR", Children: c} }

// synthImage is an installed linux-image package for a kernel release such as
// "6.8.0-149-generic", with the matching SYNTHETIC source version
// ("6.8.0-149.149").
func synthImage(rel string) dpkg.ResolvedPackage {
	abi, _, _ := splitKernelRelease(rel)
	n := abi[strings.LastIndex(abi, "-")+1:]
	return dpkg.ResolvedPackage{BinaryPackage: "linux-image-" + rel, BinaryVersion: abi + "." + n, SourcePackage: "linux-signed", SourceVersion: abi + "." + n}
}

// synthKernelInv builds an inventory running `running`; when newest is a
// linux-image-* name, that image is installed as well. A real host is booted
// into its running kernel, so that image is installed too and
// RunningBinaryPackage points at it (as dpkg.ResolveKernel would), which is
// what lets the running kernel resolve to a scorable image.
func synthKernelInv(running, newest string, pkgs ...dpkg.ResolvedPackage) inventory.Inventory {
	k := system.KernelInfo{
		Running:                      running,
		ResolvedSourcePackage:        "linux-signed",
		ResolvedSourceVersion:        "6.8.0-147.147",
		InstalledNewestBinaryPackage: newest,
	}
	if _, _, ok := splitKernelRelease(running); ok {
		pkgs = append(pkgs, synthImage(running))
		k.RunningBinaryPackage = "linux-image-" + running
	}
	if strings.HasPrefix(newest, "linux-image-") {
		pkgs = append(pkgs, synthImage(strings.TrimPrefix(newest, "linux-image-")))
	}
	return inventory.Inventory{
		Release:  system.OSRelease{VersionCodename: "noble"},
		Arch:     "amd64",
		Kernel:   k,
		Packages: pkgs,
	}
}

func TestKernelFixABI(t *testing.T) {
	cases := []struct {
		name    string
		root    *OVALNode
		running string
		extra   []string
		wantABI string
		wantRes kernelFixResult
	}{
		{"flavor AND threshold", and(crit("is-generic"), crit("abi-lt-149")), "6.8.0-147-generic", nil, "0:6.8.0-149", kernelFixFound},
		{"OR branch true without a version test means no fix", or(crit("is-generic"), crit("abi-lt-149")), "6.8.0-147-generic", nil, "", kernelFixNone},
		{"two thresholds under AND: lowest that clears", and(crit("abi-lt-148"), crit("abi-lt-149")), "6.8.0-147-generic", nil, "0:6.8.0-148", kernelFixFound},
		{"two thresholds under OR: both must be cleared", or(crit("abi-lt-148"), crit("abi-lt-149")), "6.8.0-147-generic", nil, "0:6.8.0-149", kernelFixFound},
		{"threshold on another flavor's branch is ignored", or(and(crit("is-generic"), crit("abi-lt-149")), and(crit("is-lowlatency"), crit("abi-lt-148"))), "6.8.0-147-generic", nil, "0:6.8.0-149", kernelFixFound},
		{"negation is unsupported", or(and(crit("is-generic"), crit("abi-lt-149")), and(&OVALNode{Kind: "criterion", TestRef: "is-generic", Negate: true}, crit("abi-lt-148"))), "6.8.0-147-generic", nil, "", kernelFixUnsupported},
		{"non-monotonic definition is unsupported", or(crit("abi-lt-148"), &OVALNode{Kind: "criterion", TestRef: "abi-lt-149", Negate: true}), "6.8.0-147-generic", nil, "", kernelFixUnsupported},
		{"double negation is unsupported", &OVALNode{Kind: "criteria", Operator: "AND", Negate: true, Children: []*OVALNode{{Kind: "criterion", TestRef: "abi-lt-149", Negate: true}}}, "6.8.0-147-generic", nil, "", kernelFixUnsupported},
		{"flavor only, no version test", crit("is-generic"), "6.8.0-147-generic", nil, "", kernelFixNone},
		{"non-zero epoch is unsupported", and(crit("is-generic"), crit("abi-lt-raw-1:6.8.0-149")), "6.8.0-147-generic", []string{"1:6.8.0-149"}, "", kernelFixUnsupported},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := synthKernelModel(nil, tc.extra...)
			inv := synthKernelInv(tc.running, "")
			if got := m.eval(tc.root, inv, map[string]bool{}, 0); got != ovalTrue {
				t.Fatalf("precondition: definition must be true for the running kernel, got %v", got)
			}
			abi, res := m.kernelFixABI(tc.root, inv)
			if abi != tc.wantABI || res != tc.wantRes {
				t.Fatalf("kernelFixABI = (%q, %v), want (%q, %v)", abi, res, tc.wantABI, tc.wantRes)
			}
		})
	}
}

// An invalid threshold never reaches kernelFixABI as "true": the
// variable_test itself evaluates unknown, so the kernel stays UNKNOWN.
func TestKernelInvalidThresholdIsUnknown(t *testing.T) {
	m := synthKernelModel(map[string]*OVALNode{"def-a": and(crit("is-generic"), crit("abi-lt-raw-0:6.8.0_149"))}, "0:6.8.0_149")
	inv := synthKernelInv("6.8.0-147-generic", "linux-image-6.8.0-149-generic")
	res := Correlate(inv, FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m})
	f := findingFor(t, res, "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
	if f.Exposure != Unknown || f.FixedKernelABI != "" || f.RebootRequired != nil {
		t.Fatalf("exposure %s, ABI %q, reboot %s", f.Exposure, f.FixedKernelABI, fmtBoolPtr(f.RebootRequired))
	}
}

func TestKernelCandidatesFixStates(t *testing.T) {
	cases := []struct {
		name       string
		root       *OVALNode
		extra      []string
		wantState  ExposureState
		wantABI    string
		wantReboot *bool
	}{
		{"fix ABI found and installed", and(crit("is-generic"), crit("abi-lt-149")), nil, VulnerableFixAvailable, "0:6.8.0-149", ptrBool(true)},
		{"OR branch keeps the kernel exposed with no fix", or(crit("is-generic"), crit("abi-lt-149")), nil, VulnerableNoFix, "", ptrBool(false)},
		{"unsupported threshold is UNKNOWN with reboot unknown", and(crit("is-generic"), crit("abi-lt-raw-1:6.8.0-149")), []string{"1:6.8.0-149"}, Unknown, "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := synthKernelModel(map[string]*OVALNode{"def-a": tc.root}, tc.extra...)
			inv := synthKernelInv("6.8.0-147-generic", "linux-image-6.8.0-149-generic")
			res := Correlate(inv, FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m})
			f := findingFor(t, res, "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
			if f.Exposure != tc.wantState || f.FixedKernelABI != tc.wantABI || f.FixedVersion != "" {
				t.Fatalf("exposure %s, ABI %q, fixed version %q; want %s, %q, \"\"", f.Exposure, f.FixedKernelABI, f.FixedVersion, tc.wantState, tc.wantABI)
			}
			if fmtBoolPtr(f.RebootRequired) != fmtBoolPtr(tc.wantReboot) {
				t.Errorf("RebootRequired = %s, want %s", fmtBoolPtr(f.RebootRequired), fmtBoolPtr(tc.wantReboot))
			}
		})
	}
}

// Two definitions for the same CVE with different thresholds: the result must
// not depend on map iteration order. Run repeatedly so a regression to
// "first candidate wins" is caught with high probability.
func TestKernelFixABIDeterministicAcrossDefinitions(t *testing.T) {
	m := synthKernelModel(map[string]*OVALNode{
		"def-148": and(crit("is-generic"), crit("abi-lt-148")),
		"def-149": and(crit("is-generic"), crit("abi-lt-149")),
	})
	// The newest installed image clears only the lower threshold.
	inv := synthKernelInv("6.8.0-147-generic", "linux-image-6.8.0-148-generic")
	for i := 0; i < 50; i++ {
		res := Correlate(inv, FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m})
		f := findingFor(t, res, "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
		if f.FixedKernelABI != "0:6.8.0-149" {
			t.Fatalf("run %d: FixedKernelABI = %q, want 0:6.8.0-149", i, f.FixedKernelABI)
		}
		if f.RebootRequired == nil || *f.RebootRequired {
			t.Fatalf("run %d: RebootRequired = %s, want false", i, fmtBoolPtr(f.RebootRequired))
		}
	}
}

// A NOT_EXPOSED reading from another feed must not lend its fixed version to
// the OVAL VULNERABLE_FIX_AVAILABLE winner.
func TestKernelConflictDoesNotBorrowLosingFixedVersion(t *testing.T) {
	m := synthKernelModel(map[string]*OVALNode{"def-a": and(crit("is-generic"), crit("abi-lt-149"))})
	img := dpkg.ResolvedPackage{BinaryPackage: "linux-image-6.8.0-147-generic", BinaryVersion: "6.8.0-147.147", SourcePackage: "linux-signed", SourceVersion: "6.8.0-147.147"}
	inv := synthKernelInv("6.8.0-147-generic", img.BinaryPackage, img)
	feeds := FeedSet{
		OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m,
		Advisories: map[string][]Advisory{"linux-signed": {{CVE: "CVE-SYNTHETIC-0100", SourcePackage: "linux-signed", Status: "released", FixedVersion: "6.8.0-140.140", Source: "osv"}}},
	}
	f := findingFor(t, Correlate(inv, feeds), "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
	if f.Exposure != VulnerableFixAvailable || f.FixedVersion != "" || f.FixedKernelABI != "0:6.8.0-149" {
		t.Fatalf("exposure %s, fixed version %q, ABI %q", f.Exposure, f.FixedVersion, f.FixedKernelABI)
	}
	if f.RebootRequired == nil || *f.RebootRequired {
		t.Errorf("RebootRequired = %s, want false (only the running kernel is installed)", fmtBoolPtr(f.RebootRequired))
	}
}

// OSV keys the kernel under "linux" (headers) and OVAL under the booted
// image's source; the merged component finding keeps the source fixed version
// from the same-state OSV reading and the ABI from OVAL.
func TestKernelComponentMergeKeepsFixEvidence(t *testing.T) {
	m := synthKernelModel(map[string]*OVALNode{"def-a": and(crit("is-generic"), crit("abi-lt-149"))})
	pkgs := []dpkg.ResolvedPackage{
		{BinaryPackage: "linux-headers-6.8.0-147", BinaryVersion: "6.8.0-147.147", SourcePackage: "linux", SourceVersion: "6.8.0-147.147"},
		{BinaryPackage: "linux-image-6.8.0-147-generic", BinaryVersion: "6.8.0-147.147", SourcePackage: "linux-signed", SourceVersion: "6.8.0-147.147"},
		{BinaryPackage: "linux-image-6.8.0-149-generic", BinaryVersion: "6.8.0-149.149", SourcePackage: "linux-signed", SourceVersion: "6.8.0-149.149"},
	}
	inv := synthKernelInv("6.8.0-147-generic", "linux-image-6.8.0-149-generic", pkgs...)
	feeds := FeedSet{
		OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m,
		Advisories: map[string][]Advisory{"linux": {{CVE: "CVE-SYNTHETIC-0100", SourcePackage: "linux", Status: "released", FixedVersion: "6.8.0-149.149", Source: "osv"}}},
	}
	res := Correlate(inv, feeds)
	n := 0
	for _, f := range res.Findings {
		if f.CVE == "CVE-SYNTHETIC-0100" && f.InstalledVersion == "6.8.0-147.147" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("running-kernel findings for the CVE = %d, want 1: %+v", n, res.Findings)
	}
	f := findingFor(t, res, "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
	if f.Exposure != VulnerableFixAvailable || f.FixedVersion != "6.8.0-149.149" || f.FixedKernelABI != "0:6.8.0-149" || f.Source != "osv+oval" {
		t.Fatalf("merged finding: %+v", f)
	}
	if f.RebootRequired == nil || !*f.RebootRequired {
		t.Errorf("RebootRequired = %s, want true", fmtBoolPtr(f.RebootRequired))
	}
}

// One CVE, two definitions: one resolves to an ABI, the other carries a fix
// that cannot be resolved. The resolved ABI alone does not prove the fix, so
// no ABI is claimed and reboot-required stays unknown, in either order.
func TestKernelUnresolvedDefinitionVoidsABI(t *testing.T) {
	for _, ids := range [][2]string{{"def-a", "def-b"}, {"def-b", "def-a"}} {
		m := synthKernelModel(map[string]*OVALNode{
			ids[0]: and(crit("is-generic"), crit("abi-lt-149")),
			ids[1]: and(crit("is-generic"), crit("abi-lt-raw-1:6.8.0-149")),
		}, "1:6.8.0-149")
		inv := synthKernelInv("6.8.0-147-generic", "linux-image-6.8.0-149-generic")
		f := findingFor(t, Correlate(inv, FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m}), "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
		if f.Exposure != VulnerableFixAvailable || f.FixedKernelABI != "" || f.RebootRequired != nil {
			t.Fatalf("order %v: exposure %s, ABI %q, reboot %s", ids, f.Exposure, f.FixedKernelABI, fmtBoolPtr(f.RebootRequired))
		}
	}
}

// Two thresholds for one CVE: the detail names the final (highest) ABI in
// both definition orders, not whichever definition was read first.
func TestKernelABIDetailMatchesFinalABI(t *testing.T) {
	for _, ids := range [][2]string{{"def-a", "def-b"}, {"def-b", "def-a"}} {
		m := synthKernelModel(map[string]*OVALNode{
			ids[0]: and(crit("is-generic"), crit("abi-lt-148")),
			ids[1]: and(crit("is-generic"), crit("abi-lt-149")),
		})
		f := findingFor(t, Correlate(synthKernelInv("6.8.0-147-generic", ""), FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m}), "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
		if f.FixedKernelABI != "0:6.8.0-149" || f.ExposureDetail != "running kernel ABI is below 0:6.8.0-149" {
			t.Fatalf("order %v: ABI %q, detail %q", ids, f.FixedKernelABI, f.ExposureDetail)
		}
	}
}

// OSV fixes at 6.8.0-148.148, OVAL requires ABI 6.8.0-149, and the newest
// installed image is 148: rebooting does not reach both, so it is false, and
// a 148 publication is not a fix.
func TestKernelDiscordantFixEvidenceNeedsBoth(t *testing.T) {
	m := synthKernelModel(map[string]*OVALNode{"def-a": and(crit("is-generic"), crit("abi-lt-149"))})
	pkgs := []dpkg.ResolvedPackage{
		{BinaryPackage: "linux-headers-6.8.0-147", BinaryVersion: "6.8.0-147.147", SourcePackage: "linux", SourceVersion: "6.8.0-147.147"},
		{BinaryPackage: "linux-image-6.8.0-147-generic", BinaryVersion: "6.8.0-147.147", SourcePackage: "linux-signed", SourceVersion: "6.8.0-147.147"},
		{BinaryPackage: "linux-image-6.8.0-148-generic", BinaryVersion: "6.8.0-148.148", SourcePackage: "linux-signed", SourceVersion: "6.8.0-148.148"},
	}
	inv := synthKernelInv("6.8.0-147-generic", "linux-image-6.8.0-148-generic", pkgs...)
	feeds := FeedSet{
		OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m,
		Advisories:  map[string][]Advisory{"linux": {{CVE: "CVE-SYNTHETIC-0100", SourcePackage: "linux", Status: "released", FixedVersion: "6.8.0-148.148", Source: "osv"}}},
		Remediation: map[string]RemediationEvidence{"linux-signed": {Checked: true, Published: []PublishedSource{{Version: "6.8.0-148.148", Pocket: "Updates", Status: "Published"}}}},
	}
	f := findingFor(t, Correlate(inv, feeds), "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
	if f.FixedVersion != "6.8.0-148.148" || f.FixedKernelABI != "0:6.8.0-149" {
		t.Fatalf("fix evidence: version %q, ABI %q", f.FixedVersion, f.FixedKernelABI)
	}
	if f.RebootRequired == nil || *f.RebootRequired {
		t.Errorf("RebootRequired = %s, want false", fmtBoolPtr(f.RebootRequired))
	}
	if f.Remediation.Detail == "publication found; host candidate not verified" {
		t.Errorf("a 148 publication must not count as the fix: %+v", f.Remediation)
	}
}

// OSV says the running kernel's fix needs Ubuntu Pro; merging with an OVAL
// reading for the same source must keep REQUIRES_PRO.
func TestKernelProGateSurvivesOVALMerge(t *testing.T) {
	m := synthKernelModel(map[string]*OVALNode{"def-a": and(crit("is-generic"), crit("abi-lt-149"))})
	img := dpkg.ResolvedPackage{BinaryPackage: "linux-image-6.8.0-147-generic", BinaryVersion: "6.8.0-147.147", SourcePackage: "linux-signed", SourceVersion: "6.8.0-147.147"}
	inv := synthKernelInv("6.8.0-147-generic", img.BinaryPackage, img)
	feeds := FeedSet{
		OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, OVALModel: m,
		Advisories: map[string][]Advisory{"linux-signed": {{CVE: "CVE-SYNTHETIC-0100", SourcePackage: "linux-signed", Status: "released", FixedVersion: "6.8.0-149.149+esm1", Source: "osv", Ecosystem: "Ubuntu:Pro:24.04:LTS", Availability: "Available with Ubuntu Pro"}}},
	}
	f := findingFor(t, Correlate(inv, feeds), "CVE-SYNTHETIC-0100", "linux-signed", "6.8.0-147.147")
	if f.Remediation.Status != RemediationRequiresPro {
		t.Fatalf("remediation = %+v, want REQUIRES_PRO", f.Remediation)
	}
}
