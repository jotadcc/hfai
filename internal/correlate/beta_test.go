package correlate

import (
	"testing"

	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

// Beta findings from an amd64 Ubuntu 24.04 host running the HWE 7.0 kernel.
// Package names and versions are public archive values; CVE IDs are
// SYNTHETIC. The tests describe the expected behavior and fail today.

func hweInventory(pkgs ...dpkg.ResolvedPackage) inventory.Inventory {
	return inventory.Inventory{
		Arch: "amd64",
		Kernel: system.KernelInfo{
			Running:                      "7.0.0-43-generic",
			RunningBinaryPackage:         "linux-image-7.0.0-43-generic",
			ResolvedSourcePackage:        "linux-signed-hwe-7.0",
			ResolvedSourceVersion:        "7.0.0-43.43~24.04.1",
			InstalledNewestBinaryPackage: "linux-image-7.0.0-43-generic",
		},
		Packages: pkgs,
	}
}

func betaFeeds(pkg string, a Advisory) FeedSet {
	o, ov := primaryUp()
	return FeedSet{OSV: o, OVAL: ov, Advisories: map[string][]Advisory{pkg: {a}}}
}

// False positive: the host runs the 7.0 HWE kernel and has no 6.8 kernel image,
// but linux-libc-dev and linux-tools-common (userspace packages built from the
// `linux` source) are at 6.8.0-149. Kernel CVEs fixed in 6.8.0-151 were
// reported as VULNERABLE_FIX_AVAILABLE (592 findings).
func TestBetaKernelSourceUserspacePackagesAreNotKernelExposure(t *testing.T) {
	inv := hweInventory(
		// The running HWE 7.0 image is installed, so the running kernel resolves.
		dpkg.ResolvedPackage{BinaryPackage: "linux-image-7.0.0-43-generic", BinaryVersion: "7.0.0-43.43~24.04.1", SourcePackage: "linux-signed-hwe-7.0", SourceVersion: "7.0.0-43.43~24.04.1"},
		dpkg.ResolvedPackage{BinaryPackage: "linux-libc-dev", BinaryVersion: "6.8.0-149.149", SourcePackage: "linux", SourceVersion: "6.8.0-149.149"},
		dpkg.ResolvedPackage{BinaryPackage: "linux-tools-common", BinaryVersion: "6.8.0-149.149", SourcePackage: "linux", SourceVersion: "6.8.0-149.149"},
	)
	a := Advisory{CVE: "CVE-SYNTHETIC-1", SourcePackage: "linux", Status: "released", Source: "osv", FixedVersion: "6.8.0-151.151", Priority: "critical",
		Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "6.8.0-151.151"}}}}}
	r := Correlate(inv, betaFeeds("linux", a))
	for _, f := range r.Findings {
		// A kernel CVE of the generic linux source must not attach to residual
		// linux-libc-dev / linux-tools-common on a host whose running kernel is
		// a different variant: reject any exposed OR unknown match, not only
		// VULNERABLE_FIX_AVAILABLE.
		if f.CVE == "CVE-SYNTHETIC-1" && f.Exposure != NotExposed {
			t.Fatalf("userspace packages of the kernel source must not be reported as kernel exposure: %+v", f)
		}
	}
}

// False positive: a superseded HWE header package (7.0.0-42, not the running
// kernel) was flagged for a CVE fixed in 7.0.0-43, which is the running kernel.
func TestBetaSupersededHWEHeadersAreNotExposure(t *testing.T) {
	inv := hweInventory(
		dpkg.ResolvedPackage{BinaryPackage: "linux-headers-7.0.0-42-generic", BinaryVersion: "7.0.0-42.42~24.04.1", SourcePackage: "linux-hwe-7.0", SourceVersion: "7.0.0-42.42~24.04.1"},
		dpkg.ResolvedPackage{BinaryPackage: "linux-image-7.0.0-43-generic", BinaryVersion: "7.0.0-43.43~24.04.1", SourcePackage: "linux-signed-hwe-7.0", SourceVersion: "7.0.0-43.43~24.04.1"},
	)
	a := Advisory{CVE: "CVE-SYNTHETIC-2", SourcePackage: "linux-hwe-7.0", Status: "released", Source: "osv", FixedVersion: "7.0.0-43.43~24.04.1", Priority: "critical",
		Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "7.0.0-43.43~24.04.1"}}}}}
	r := Correlate(inv, betaFeeds("linux-hwe-7.0", a))
	// Positive control: the test must not pass merely because correlation
	// dropped the superseded header package. The applicable installed/running
	// kernel image of the same variant (linux-signed-hwe-7.0 at 7.0.0-43, which
	// already carries the fix) must still be assessed and reported NOT_EXPOSED.
	var assessed bool
	for _, f := range r.Findings {
		if f.CVE != "CVE-SYNTHETIC-2" {
			continue
		}
		if f.Exposure != NotExposed {
			t.Fatalf("the running kernel already carries the fix: %+v", f)
		}
		if f.SourcePackage == "linux-signed-hwe-7.0" && f.InstalledVersion == "7.0.0-43.43~24.04.1" {
			assessed = true
		}
	}
	if !assessed {
		t.Fatalf("the running kernel image of the same variant must still be assessed for CVE-SYNTHETIC-2: %+v", r.Findings)
	}
}

// A second kernel image is genuinely installed alongside the running HWE 7.0
// kernel: a generic 6.8 image carried by its signed alias (linux-signed),
// with the matching linux-libc-dev userspace package under the unsigned
// `linux` source. Only the running kernel image is scored (maintainer decision
// F7, docs/scoring.md §Running kernel is the only scored kernel image), so this
// non-running image must produce no finding — the `linux` advisory keyed under
// the unsigned source must not surface a scored row for it. The image is listed
// informationally instead, and the fixed userspace package cannot mask it.
func TestBetaSecondInstalledImageIsInformationalNotScored(t *testing.T) {
	inv := hweInventory(
		// The booted HWE 7.0 image and its userspace, so the running kernel is
		// itself a non-generic variant.
		dpkg.ResolvedPackage{BinaryPackage: "linux-image-7.0.0-43-generic", BinaryVersion: "7.0.0-43.43~24.04.1", SourcePackage: "linux-signed-hwe-7.0", SourceVersion: "7.0.0-43.43~24.04.1"},
		// A genuinely installed generic 6.8 image (signed alias) plus its
		// unsigned-source userspace package at the same ABI.
		dpkg.ResolvedPackage{BinaryPackage: "linux-image-6.8.0-52-generic", BinaryVersion: "6.8.0-52.52", SourcePackage: "linux-signed", SourceVersion: "6.8.0-52.52"},
		dpkg.ResolvedPackage{BinaryPackage: "linux-libc-dev", BinaryVersion: "6.8.0-52.52", SourcePackage: "linux", SourceVersion: "6.8.0-52.52"},
	)
	// Advisory for the unsigned `linux` source, fixed above the installed 6.8
	// image: under the old rule the image at 6.8.0-52 was reported exposed.
	a := Advisory{CVE: "CVE-SYNTHETIC-3", SourcePackage: "linux", Status: "released", Source: "osv", FixedVersion: "6.8.0-60.60", Priority: "high",
		Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "6.8.0-60.60"}}}}}
	r := Correlate(inv, betaFeeds("linux", a))

	// The non-running 6.8 image is not scored (no finding, in any state).
	noFindingForCVE(t, r, "CVE-SYNTHETIC-3")
	// It is listed informationally instead, at its own version.
	if !hasNonRunningImage(r, "linux-image-6.8.0-52-generic", "6.8.0-52.52") {
		t.Fatalf("the non-running 6.8 image must be listed informationally: %+v", r.NonRunningKernelImages)
	}
}

// Userspace leftovers of the generic `linux` source (linux-libc-dev,
// linux-tools-common, linux-headers) at an ABI newer than or equal to the
// running HWE 7.0 kernel, with no corresponding generic kernel image
// installed, must never be reported as kernel exposure. The old filter only
// excluded image-less packages *older* than the running kernel.
func TestBetaNewerEqualUserspaceLeftoversAreNotExposure(t *testing.T) {
	for _, tc := range []struct {
		name string
		ver  string // generic linux-source version with no installed image
	}{
		{"equal ABI to running", "7.0.0-43.43"},
		{"newer ABI than running", "7.0.0-50.50"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv := hweInventory(
				dpkg.ResolvedPackage{BinaryPackage: "linux-image-7.0.0-43-generic", BinaryVersion: "7.0.0-43.43~24.04.1", SourcePackage: "linux-signed-hwe-7.0", SourceVersion: "7.0.0-43.43~24.04.1"},
				dpkg.ResolvedPackage{BinaryPackage: "linux-libc-dev", BinaryVersion: tc.ver, SourcePackage: "linux", SourceVersion: tc.ver},
				dpkg.ResolvedPackage{BinaryPackage: "linux-headers-" + tc.ver, BinaryVersion: tc.ver, SourcePackage: "linux", SourceVersion: tc.ver},
			)
			a := Advisory{CVE: "CVE-SYNTHETIC-4", SourcePackage: "linux", Status: "released", Source: "osv", FixedVersion: "7.0.0-60.60", Priority: "critical",
				Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "7.0.0-60.60"}}}}}
			r := Correlate(inv, betaFeeds("linux", a))
			for _, f := range r.Findings {
				if f.CVE == "CVE-SYNTHETIC-4" {
					t.Fatalf("image-less generic userspace leftover at %s must not be kernel exposure: %+v", tc.ver, f)
				}
			}
		})
	}
}

// A non-running signed kernel image is genuinely installed with no matching
// generic userspace package: no installed (source, version) pair carries the
// "linux" source the advisory is keyed under. It is not scored (maintainer
// decision F7, docs/scoring.md §Running kernel is the only scored kernel image),
// but it must still be recognized as an installed image (across its variant's
// source aliases) so it is listed informationally rather than silently dropped.
func TestBetaSignedImageWithoutUserspaceIsInformational(t *testing.T) {
	inv := hweInventory(
		dpkg.ResolvedPackage{BinaryPackage: "linux-image-7.0.0-43-generic", BinaryVersion: "7.0.0-43.43~24.04.1", SourcePackage: "linux-signed-hwe-7.0", SourceVersion: "7.0.0-43.43~24.04.1"},
		// A second, genuinely installed generic 6.8 image under the signed
		// alias, and nothing else of the generic linux source (no linux-libc-dev,
		// no headers).
		dpkg.ResolvedPackage{BinaryPackage: "linux-image-6.8.0-52-generic", BinaryVersion: "6.8.0-52.52", SourcePackage: "linux-signed", SourceVersion: "6.8.0-52.52"},
	)
	a := Advisory{CVE: "CVE-SYNTHETIC-5", SourcePackage: "linux", Status: "released", Source: "osv", FixedVersion: "6.8.0-60.60", Priority: "high",
		Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "6.8.0-60.60"}}}}}
	r := Correlate(inv, betaFeeds("linux", a))

	// Not scored, but listed informationally at its own version.
	noFindingForCVE(t, r, "CVE-SYNTHETIC-5")
	if !hasNonRunningImage(r, "linux-image-6.8.0-52-generic", "6.8.0-52.52") {
		t.Fatalf("the non-running signed image must be listed informationally: %+v", r.NonRunningKernelImages)
	}
}

// A userspace package and a non-running installed image share an ABI but carry
// different source versions: the userspace linux-libc-dev is above the fix while
// the image is below it. The non-running image is not scored (maintainer
// decision F7, docs/scoring.md §Running kernel is the only scored kernel image),
// so it produces no finding — and critically the fixed userspace version at the
// shared ABI must not produce a spurious NOT_EXPOSED "clean" row for it either.
// The image is listed informationally.
func TestBetaSharedABIUserspaceDoesNotMaskInformationalImage(t *testing.T) {
	inv := hweInventory(
		dpkg.ResolvedPackage{BinaryPackage: "linux-image-7.0.0-43-generic", BinaryVersion: "7.0.0-43.43~24.04.1", SourcePackage: "linux-signed-hwe-7.0", SourceVersion: "7.0.0-43.43~24.04.1"},
		// Image below the fix (6.8.0-52.52), userspace above it (6.8.0-52.70):
		// the same ABI 6.8.0-52, but different source versions.
		dpkg.ResolvedPackage{BinaryPackage: "linux-image-6.8.0-52-generic", BinaryVersion: "6.8.0-52.52", SourcePackage: "linux-signed", SourceVersion: "6.8.0-52.52"},
		dpkg.ResolvedPackage{BinaryPackage: "linux-libc-dev", BinaryVersion: "6.8.0-52.70", SourcePackage: "linux", SourceVersion: "6.8.0-52.70"},
	)
	a := Advisory{CVE: "CVE-SYNTHETIC-6", SourcePackage: "linux", Status: "released", Source: "osv", FixedVersion: "6.8.0-52.60", Priority: "critical",
		Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "6.8.0-52.60"}}}}}
	r := Correlate(inv, betaFeeds("linux", a))

	// No scored row of any kind for this non-running image — in particular no
	// NOT_EXPOSED row borrowed from the fixed userspace at the shared ABI.
	noFindingForCVE(t, r, "CVE-SYNTHETIC-6")
	if !hasNonRunningImage(r, "linux-image-6.8.0-52-generic", "6.8.0-52.52") {
		t.Fatalf("the non-running image below the fix must be listed informationally: %+v", r.NonRunningKernelImages)
	}
}

// A version-tracking metapackage (linux-image-generic) is not a bootable
// image: even though its source version parses an ABI, it must not validate
// image-less userspace leftovers at that ABI into a kernel-exposure finding.
func TestBetaMetapackageIsNotAnInstalledImage(t *testing.T) {
	inv := hweInventory(
		// The running HWE 7.0 image is installed, so the running kernel resolves.
		dpkg.ResolvedPackage{BinaryPackage: "linux-image-7.0.0-43-generic", BinaryVersion: "7.0.0-43.43~24.04.1", SourcePackage: "linux-signed-hwe-7.0", SourceVersion: "7.0.0-43.43~24.04.1"},
		// The generic metapackage, whose source version carries a parseable ABI
		// but which boots nothing on its own.
		dpkg.ResolvedPackage{BinaryPackage: "linux-image-generic", BinaryVersion: "6.8.0-52.52", SourcePackage: "linux-meta", SourceVersion: "6.8.0-52.52"},
		// Image-less generic userspace leftovers at the same ABI.
		dpkg.ResolvedPackage{BinaryPackage: "linux-libc-dev", BinaryVersion: "6.8.0-52.52", SourcePackage: "linux", SourceVersion: "6.8.0-52.52"},
		dpkg.ResolvedPackage{BinaryPackage: "linux-headers-6.8.0-52-generic", BinaryVersion: "6.8.0-52.52", SourcePackage: "linux", SourceVersion: "6.8.0-52.52"},
	)
	a := Advisory{CVE: "CVE-SYNTHETIC-7", SourcePackage: "linux", Status: "released", Source: "osv", FixedVersion: "6.8.0-60.60", Priority: "critical",
		Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "6.8.0-60.60"}}}}}
	r := Correlate(inv, betaFeeds("linux", a))
	for _, f := range r.Findings {
		if f.CVE == "CVE-SYNTHETIC-7" {
			t.Fatalf("a metapackage plus image-less leftovers must not be an installed image / kernel exposure: %+v", f)
		}
	}
}

// When the running kernel cannot be resolved, image-based filtering still
// applies: a kernel-source userspace package with no installed image backing
// it must not produce an ordinary exposure finding. The image association
// cannot be established, so it is retained as UNKNOWN, never VULNERABLE.
func TestBetaUnresolvedKernelImagelessUserspaceIsUnknown(t *testing.T) {
	inv := inventory.Inventory{
		Arch: "amd64",
		Kernel: system.KernelInfo{
			Running: "6.8.0-52-generic", // resolved source package/version empty
		},
		Packages: []dpkg.ResolvedPackage{
			{BinaryPackage: "linux-libc-dev", BinaryVersion: "6.8.0-52.52", SourcePackage: "linux", SourceVersion: "6.8.0-52.52"},
		},
	}
	a := Advisory{CVE: "CVE-SYNTHETIC-8", SourcePackage: "linux", Status: "released", Source: "osv", FixedVersion: "6.8.0-60.60", Priority: "critical",
		Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "6.8.0-60.60"}}}}}
	r := Correlate(inv, betaFeeds("linux", a))
	var found bool
	for _, f := range r.Findings {
		if f.CVE != "CVE-SYNTHETIC-8" {
			continue
		}
		found = true
		if f.Exposure != Unknown {
			t.Fatalf("image-less kernel userspace with an unresolved running kernel must be UNKNOWN, not %q: %+v", f.Exposure, f)
		}
	}
	if !found {
		t.Fatalf("the image-less kernel userspace leftover must be retained as UNKNOWN, not dropped: %+v", r.Findings)
	}
}

// The only installed package of the running HWE kernel is its signed image;
// there is no linux-hwe-7.0 userspace package. A linux-hwe-7.0-keyed advisory
// must still reach the running image through source aliases and be assessed
// at the running image's version.
func TestBetaRunningSignedImageWithoutUserspaceIsAssessed(t *testing.T) {
	inv := hweInventory(
		dpkg.ResolvedPackage{BinaryPackage: "linux-image-7.0.0-43-generic", BinaryVersion: "7.0.0-43.43~24.04.1", SourcePackage: "linux-signed-hwe-7.0", SourceVersion: "7.0.0-43.43~24.04.1"},
	)
	a := Advisory{CVE: "CVE-SYNTHETIC-9", SourcePackage: "linux-hwe-7.0", Status: "released", Source: "osv", FixedVersion: "7.0.0-50.50~24.04.1", Priority: "high",
		Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "7.0.0-50.50~24.04.1"}}}}}
	r := Correlate(inv, betaFeeds("linux-hwe-7.0", a))

	var found *Finding
	for i := range r.Findings {
		if r.Findings[i].CVE == "CVE-SYNTHETIC-9" {
			f := r.Findings[i]
			found = &f
		}
	}
	if found == nil {
		t.Fatalf("the running signed image must be assessed for the linux-hwe-7.0 advisory even without a matching userspace package: %+v", r.Findings)
	}
	if found.SourcePackage != "linux-signed-hwe-7.0" || found.InstalledVersion != "7.0.0-43.43~24.04.1" {
		t.Fatalf("running image must be assessed at linux-signed-hwe-7.0 7.0.0-43.43~24.04.1, got %s %s: %+v", found.SourcePackage, found.InstalledVersion, *found)
	}
	if found.Exposure != VulnerableFixAvailable {
		t.Fatalf("running image exposure = %q, want VULNERABLE_FIX_AVAILABLE: %+v", found.Exposure, *found)
	}
}

// Regression for the F7 beta host: the running kernel is 6.8.0-151-generic-64k
// (source linux-signed 6.8.0-151.151), a generic flavor of the same ABI is
// installed, and a fallback 6.8.0-147-generic (source linux-signed 6.8.0-147.147)
// is left on the host. On that host the fallback image produced thousands of
// VULNERABLE_FIX_AVAILABLE findings plus no-fix findings that duplicated the
// running image's rows. Only the running kernel image is scored (maintainer
// decision F7, docs/scoring.md §Running kernel is the only scored kernel image),
// so the fallback must produce no scored finding and no duplicate rows, be
// listed informationally, and leave the running image's findings unchanged.
// The sibling generic flavor shares the running image's source version but is a
// different installed binary, so it too is listed informationally (only the
// running binary is the scored running image).
// CVE IDs are SYNTHETIC; versions are public archive values.
func TestBetaNonRunningKernelImagesAreNotScored(t *testing.T) {
	pkgs := []dpkg.ResolvedPackage{
		// The running kernel image (generic-64k) and the generic sibling flavor of
		// the same ABI/source version — only the running binary is scored; the
		// sibling is listed informationally.
		{BinaryPackage: "linux-image-6.8.0-151-generic-64k", BinaryVersion: "6.8.0-151.151", SourcePackage: "linux-signed", SourceVersion: "6.8.0-151.151"},
		{BinaryPackage: "linux-image-6.8.0-151-generic", BinaryVersion: "6.8.0-151.151", SourcePackage: "linux-signed", SourceVersion: "6.8.0-151.151"},
		// The fallback image still installed: a different ABI, not the running one.
		{BinaryPackage: "linux-image-6.8.0-147-generic", BinaryVersion: "6.8.0-147.147", SourcePackage: "linux-signed", SourceVersion: "6.8.0-147.147"},
		// Running-kernel userspace under the unsigned source, to exercise the
		// linux/linux-signed alias split the way it runs in production.
		{BinaryPackage: "linux-headers-6.8.0-151-generic-64k", BinaryVersion: "6.8.0-151.151", SourcePackage: "linux", SourceVersion: "6.8.0-151.151"},
	}
	inv := inventory.Inventory{
		Arch:     "amd64",
		Release:  system.OSRelease{VersionCodename: "noble"},
		Packages: pkgs,
		Kernel:   dpkg.ResolveKernel("6.8.0-151-generic-64k", pkgs),
	}
	osv, oval := primaryUp()
	feeds := FeedSet{OSV: osv, OVAL: oval, Advisories: map[string][]Advisory{
		"linux-signed": {
			// A no-fix CVE that applies to both the running image (6.8.0-151.151)
			// and the fallback (6.8.0-147.147): under the old rule it produced two
			// rows, one per installed version. Now only the running row survives.
			{CVE: "CVE-SYNTHETIC-7200", SourcePackage: "linux-signed", Status: "needed", Source: "oval", Priority: "high"},
			// A running-kernel CVE with a fix above the running version: the
			// running image stays VULNERABLE_FIX_AVAILABLE, unaffected by this change.
			{CVE: "CVE-SYNTHETIC-7101", SourcePackage: "linux-signed", Status: "released", FixedVersion: "6.8.0-152.152", Source: "oval", Priority: "critical"},
		},
		"linux": {
			// A CVE fixed at 6.8.0-148.148: the running image (above the fix) is
			// NOT_EXPOSED, while the fallback (6.8.0-147.147, below the fix) was the
			// source of the fallback-only VULNERABLE_FIX_AVAILABLE flood. It must no
			// longer be scored.
			{CVE: "CVE-SYNTHETIC-7147", SourcePackage: "linux", Status: "released", FixedVersion: "6.8.0-148.148", Source: "osv",
				Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "6.8.0-148.148"}}}}},
		},
	}}
	r := Correlate(inv, feeds)

	// 1. Nothing is scored at the fallback image's version.
	for _, f := range r.Findings {
		if f.InstalledVersion == "6.8.0-147.147" {
			t.Errorf("the non-running fallback image (6.8.0-147.147) must not be scored, got %+v", f)
		}
	}

	// 2. No finding for the fallback-only fixed CVE at the fallback version, and
	//    no duplicate rows: every CVE appears at most once.
	counts := map[string]int{}
	for _, f := range r.Findings {
		counts[f.CVE]++
	}
	for cve, n := range counts {
		if n > 1 {
			t.Errorf("CVE %s produced %d rows, want no duplicates across installed images", cve, n)
		}
	}

	// 3. The fallback image is listed informationally; so is the generic sibling
	//    flavor built from the running image's own source version — only the
	//    running binary (generic-64k) is the scored running image. The running
	//    binary itself must never appear in the informational list.
	if !hasNonRunningImage(r, "linux-image-6.8.0-147-generic", "6.8.0-147.147") {
		t.Errorf("the fallback image must be listed informationally: %+v", r.NonRunningKernelImages)
	}
	if !hasNonRunningImage(r, "linux-image-6.8.0-151-generic", "6.8.0-151.151") {
		t.Errorf("the sibling generic flavor at the running source version must be listed informationally: %+v", r.NonRunningKernelImages)
	}
	for _, img := range r.NonRunningKernelImages {
		if img.BinaryPackage == "linux-image-6.8.0-151-generic-64k" {
			t.Errorf("the running binary must not be listed as a non-running image: %+v", img)
		}
	}

	// 4. The running image's findings are unchanged: the no-fix CVE is a single
	//    VULNERABLE_NO_FIX row at the running version, and the fixed CVE above
	//    the running version is VULNERABLE_FIX_AVAILABLE.
	noFix := findingFor(t, r, "CVE-SYNTHETIC-7200", "linux-signed", "6.8.0-151.151")
	if noFix.Exposure != VulnerableNoFix {
		t.Errorf("running no-fix CVE exposure = %q, want VULNERABLE_NO_FIX", noFix.Exposure)
	}
	fixAvail := findingFor(t, r, "CVE-SYNTHETIC-7101", "linux-signed", "6.8.0-151.151")
	if fixAvail.Exposure != VulnerableFixAvailable {
		t.Errorf("running fix-available CVE exposure = %q, want VULNERABLE_FIX_AVAILABLE", fixAvail.Exposure)
	}
}

// Focused regression for the review follow-up to PR #39: an installed non-running
// kernel flavor that shares the running image's source version — here
// linux-image-6.8.0-151-generic installed next to the running
// linux-image-6.8.0-151-generic-64k, both from linux-signed 6.8.0-151.151 — must
// be listed informationally, not treated as the running image and omitted. The
// running image is identified by its binary package, so the sibling is separated
// from it even though the (source, version) pair is identical. The running
// image's own assessment must be byte-for-byte unchanged by the sibling's
// presence, and the sibling must never be scored. CVE IDs are SYNTHETIC.
func TestBetaSiblingFlavorAtRunningVersionIsInformational(t *testing.T) {
	running := dpkg.ResolvedPackage{BinaryPackage: "linux-image-6.8.0-151-generic-64k", BinaryVersion: "6.8.0-151.151", SourcePackage: "linux-signed", SourceVersion: "6.8.0-151.151"}
	sibling := dpkg.ResolvedPackage{BinaryPackage: "linux-image-6.8.0-151-generic", BinaryVersion: "6.8.0-151.151", SourcePackage: "linux-signed", SourceVersion: "6.8.0-151.151"}
	userspace := dpkg.ResolvedPackage{BinaryPackage: "linux-headers-6.8.0-151-generic-64k", BinaryVersion: "6.8.0-151.151", SourcePackage: "linux", SourceVersion: "6.8.0-151.151"}

	feeds := func() FeedSet {
		osv, oval := primaryUp()
		return FeedSet{OSV: osv, OVAL: oval, Advisories: map[string][]Advisory{
			"linux-signed": {
				{CVE: "CVE-SYNTHETIC-7300", SourcePackage: "linux-signed", Status: "needed", Source: "oval", Priority: "high"},
			},
		}}
	}
	mkInv := func(pkgs ...dpkg.ResolvedPackage) inventory.Inventory {
		return inventory.Inventory{
			Arch:     "amd64",
			Release:  system.OSRelease{VersionCodename: "noble"},
			Packages: pkgs,
			Kernel:   dpkg.ResolveKernel("6.8.0-151-generic-64k", pkgs),
		}
	}

	// Baseline: the running image alone, without the sibling installed.
	baseline := Correlate(mkInv(running, userspace), feeds())
	// With the sibling flavor installed at the same source version.
	withSibling := Correlate(mkInv(running, sibling, userspace), feeds())

	// The sibling is listed informationally at its own binary name/version.
	if !hasNonRunningImage(withSibling, "linux-image-6.8.0-151-generic", "6.8.0-151.151") {
		t.Errorf("sibling flavor must be listed informationally: %+v", withSibling.NonRunningKernelImages)
	}
	// The running binary is never listed as non-running.
	for _, img := range withSibling.NonRunningKernelImages {
		if img.BinaryPackage == "linux-image-6.8.0-151-generic-64k" {
			t.Errorf("the running binary must not be listed as a non-running image: %+v", img)
		}
	}
	// Baseline has no informational images at all; the sibling is the only addition.
	if len(baseline.NonRunningKernelImages) != 0 {
		t.Errorf("baseline (running image only) must list no non-running images: %+v", baseline.NonRunningKernelImages)
	}
	if len(withSibling.NonRunningKernelImages) != 1 {
		t.Errorf("exactly one informational image expected (the sibling), got %+v", withSibling.NonRunningKernelImages)
	}

	// The sibling is never scored: no finding is produced at the sibling binary,
	// and no CVE is duplicated across the two same-version images.
	counts := map[string]int{}
	for _, f := range withSibling.Findings {
		counts[f.CVE]++
	}
	if counts["CVE-SYNTHETIC-7300"] != 1 {
		t.Errorf("CVE-SYNTHETIC-7300 must produce exactly one (running-image) row, got %d: %+v", counts["CVE-SYNTHETIC-7300"], withSibling.Findings)
	}

	// The running image's assessment is unchanged by the sibling's presence.
	if len(baseline.Findings) != len(withSibling.Findings) {
		t.Fatalf("sibling changed the running image's finding count: baseline %+v vs %+v", baseline.Findings, withSibling.Findings)
	}
	for i := range baseline.Findings {
		b, w := baseline.Findings[i], withSibling.Findings[i]
		if b.CVE != w.CVE || b.SourcePackage != w.SourcePackage || b.InstalledVersion != w.InstalledVersion || b.Exposure != w.Exposure {
			t.Errorf("running finding %d changed with the sibling installed: %+v vs %+v", i, b, w)
		}
	}
}

// Regression for the review follow-up: an advisory keyed specifically to a
// sibling (non-running) kernel image binary must not become a running-kernel
// finding. The running image is linux-image-6.8.0-151-generic-64k and a generic
// sibling of the same source version is installed; both share the running
// source (source-keyed advisories legitimately apply to the running kernel), so
// the package loop collects binary-keyed advisories for every image binary in
// the group. An advisory keyed to the sibling binary (not the source, not the
// running binary) must be dropped — it neither produces a finding nor changes
// the score (identical finding set) — while an advisory keyed to the running
// binary still produces its finding. Since the score is a pure function of the
// findings, an unchanged finding set is an unchanged score. CVE IDs are
// SYNTHETIC.
func TestSiblingBinaryKeyedAdvisoryIsNotScored(t *testing.T) {
	running := dpkg.ResolvedPackage{BinaryPackage: "linux-image-6.8.0-151-generic-64k", BinaryVersion: "6.8.0-151.151", SourcePackage: "linux-signed", SourceVersion: "6.8.0-151.151"}
	sibling := dpkg.ResolvedPackage{BinaryPackage: "linux-image-6.8.0-151-generic", BinaryVersion: "6.8.0-151.151", SourcePackage: "linux-signed", SourceVersion: "6.8.0-151.151"}
	userspace := dpkg.ResolvedPackage{BinaryPackage: "linux-headers-6.8.0-151-generic-64k", BinaryVersion: "6.8.0-151.151", SourcePackage: "linux", SourceVersion: "6.8.0-151.151"}
	pkgs := []dpkg.ResolvedPackage{running, sibling, userspace}
	inv := inventory.Inventory{
		Arch:     "amd64",
		Release:  system.OSRelease{VersionCodename: "noble"},
		Packages: pkgs,
		Kernel:   dpkg.ResolveKernel("6.8.0-151-generic-64k", pkgs),
	}

	// A source-keyed advisory that legitimately applies to the running kernel is
	// the baseline the binary-keyed advisories must be measured against.
	feeds := func(extra map[string][]Advisory) FeedSet {
		osv, oval := primaryUp()
		adv := map[string][]Advisory{
			"linux-signed": {{CVE: "CVE-SYNTHETIC-7400", SourcePackage: "linux-signed", Status: "needed", Source: "oval", Priority: "high"}},
		}
		for k, v := range extra {
			adv[k] = append(adv[k], v...)
		}
		return FeedSet{OSV: osv, OVAL: oval, Advisories: adv}
	}

	baseline := Correlate(inv, feeds(nil))

	// An advisory keyed to the sibling (non-running) image binary: it must not
	// produce a finding, and must leave the finding set (and thus the score)
	// byte-for-byte unchanged.
	siblingKeyed := Correlate(inv, feeds(map[string][]Advisory{
		"linux-image-6.8.0-151-generic": {{CVE: "CVE-SYNTHETIC-7401", BinaryPackage: "linux-image-6.8.0-151-generic", Status: "needed", Source: "oval", Priority: "critical"}},
	}))
	for _, f := range siblingKeyed.Findings {
		if f.CVE == "CVE-SYNTHETIC-7401" {
			t.Errorf("sibling-binary-keyed advisory must not produce a running-kernel finding: %+v", f)
		}
	}
	if len(baseline.Findings) != len(siblingKeyed.Findings) {
		t.Fatalf("sibling-binary-keyed advisory changed the finding count: baseline %+v vs %+v", baseline.Findings, siblingKeyed.Findings)
	}
	for i := range baseline.Findings {
		b, s := baseline.Findings[i], siblingKeyed.Findings[i]
		if b.CVE != s.CVE || b.SourcePackage != s.SourcePackage || b.InstalledVersion != s.InstalledVersion || b.Exposure != s.Exposure {
			t.Errorf("finding %d changed with the sibling-keyed advisory: %+v vs %+v", i, b, s)
		}
	}

	// An advisory keyed to the running image binary still produces its finding,
	// assessed at the running kernel's own (source, version).
	runningKeyed := Correlate(inv, feeds(map[string][]Advisory{
		"linux-image-6.8.0-151-generic-64k": {{CVE: "CVE-SYNTHETIC-7402", BinaryPackage: "linux-image-6.8.0-151-generic-64k", Status: "needed", Source: "oval", Priority: "high"}},
	}))
	f := findingFor(t, runningKeyed, "CVE-SYNTHETIC-7402", "linux-signed", "6.8.0-151.151")
	if f.Exposure != VulnerableNoFix {
		t.Errorf("running-binary-keyed advisory exposure = %q, want VULNERABLE_NO_FIX", f.Exposure)
	}
}

// A userspace package at the running kernel's ABI is already above the fix,
// while the running image is still below it. The advisory must be assessed
// against the running image's version, not the userspace version.
func TestBetaRunningImageNotMaskedByUserspaceAtSameABI(t *testing.T) {
	inv := hweInventory(
		dpkg.ResolvedPackage{BinaryPackage: "linux-image-7.0.0-43-generic", BinaryVersion: "7.0.0-43.43~24.04.1", SourcePackage: "linux-signed-hwe-7.0", SourceVersion: "7.0.0-43.43~24.04.1"},
		dpkg.ResolvedPackage{BinaryPackage: "linux-headers-7.0.0-43-generic", BinaryVersion: "7.0.0-43.80~24.04.1", SourcePackage: "linux-hwe-7.0", SourceVersion: "7.0.0-43.80~24.04.1"},
	)
	a := Advisory{CVE: "CVE-SYNTHETIC-10", SourcePackage: "linux-hwe-7.0", Status: "released", Source: "osv", FixedVersion: "7.0.0-43.60~24.04.1", Priority: "critical",
		Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "7.0.0-43.60~24.04.1"}}}}}
	r := Correlate(inv, betaFeeds("linux-hwe-7.0", a))

	var vulnerable bool
	for _, f := range r.Findings {
		if f.CVE != "CVE-SYNTHETIC-10" {
			continue
		}
		if f.Exposure == NotExposed {
			t.Fatalf("a fixed userspace version must not mask the vulnerable running image: %+v", f)
		}
		if f.SourcePackage == "linux-signed-hwe-7.0" && f.InstalledVersion == "7.0.0-43.43~24.04.1" && f.Exposure == VulnerableFixAvailable {
			vulnerable = true
		}
	}
	if !vulnerable {
		t.Fatalf("the running image below the fix must be VULNERABLE_FIX_AVAILABLE at 7.0.0-43.43~24.04.1: %+v", r.Findings)
	}
}
