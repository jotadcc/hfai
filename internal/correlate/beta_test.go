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
// `linux` source. The `linux` advisory, keyed under the unsigned source, must
// still reach that installed image and be assessed at the image's own 6.8 ABI
// across the signed/unsigned alias — not dropped as an older, different
// variant.
func TestBetaSecondInstalledImageIsAssessedAtOwnVersion(t *testing.T) {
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
	// image: the image at 6.8.0-52 is below the fix and genuinely exposed.
	a := Advisory{CVE: "CVE-SYNTHETIC-3", SourcePackage: "linux", Status: "released", Source: "osv", FixedVersion: "6.8.0-60.60", Priority: "high",
		Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "6.8.0-60.60"}}}}}
	r := Correlate(inv, betaFeeds("linux", a))

	var found *Finding
	for i := range r.Findings {
		if r.Findings[i].CVE == "CVE-SYNTHETIC-3" {
			f := r.Findings[i]
			found = &f
		}
	}
	if found == nil {
		t.Fatalf("the installed 6.8 kernel image must be assessed for CVE-SYNTHETIC-3, not dropped: %+v", r.Findings)
	}
	// Assessed at its own 6.8.0-52 version (not the running 7.0 version, and
	// not silently dropped), so a real exposure in the second image survives.
	if found.InstalledVersion != "6.8.0-52.52" {
		t.Fatalf("second image must be assessed at its own version 6.8.0-52.52, got %q: %+v", found.InstalledVersion, *found)
	}
	if found.Exposure != VulnerableFixAvailable {
		t.Fatalf("second installed image exposure = %q, want VULNERABLE_FIX_AVAILABLE: %+v", found.Exposure, *found)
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

// A signed kernel image is genuinely installed with no matching generic
// userspace package: no installed (source, version) pair carries the "linux"
// source the advisory is keyed under. The image must still be found by looking
// up advisories across its variant's source aliases (linux / linux-signed /
// linux-meta) and assessed at its own version, rather than being missed.
func TestBetaSignedImageWithoutUserspaceIsAssessed(t *testing.T) {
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

	var found *Finding
	for i := range r.Findings {
		if r.Findings[i].CVE == "CVE-SYNTHETIC-5" {
			f := r.Findings[i]
			found = &f
		}
	}
	if found == nil {
		t.Fatalf("the signed image must be assessed for the linux-keyed advisory even without a linux userspace package: %+v", r.Findings)
	}
	if found.InstalledVersion != "6.8.0-52.52" {
		t.Fatalf("signed image must be assessed at its own version 6.8.0-52.52, got %q: %+v", found.InstalledVersion, *found)
	}
	if found.Exposure != VulnerableFixAvailable {
		t.Fatalf("signed image exposure = %q, want VULNERABLE_FIX_AVAILABLE: %+v", found.Exposure, *found)
	}
}

// A userspace package and an installed image share an ABI but carry different
// source versions: the userspace linux-libc-dev is above the fix while the
// image is below it. The advisory must be assessed against the image's own
// (lower) source version, so the fixed userspace version cannot make the
// vulnerable image read NOT_EXPOSED.
func TestBetaImageAssessedNotUserspaceAtSharedABI(t *testing.T) {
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

	var vulnerable bool
	for _, f := range r.Findings {
		if f.CVE != "CVE-SYNTHETIC-6" {
			continue
		}
		if f.Exposure == NotExposed {
			t.Fatalf("a fixed userspace version must not mask the vulnerable image: %+v", f)
		}
		if f.InstalledVersion == "6.8.0-52.52" && f.Exposure == VulnerableFixAvailable {
			vulnerable = true
		}
	}
	if !vulnerable {
		t.Fatalf("the installed image below the fix must be VULNERABLE_FIX_AVAILABLE at its own 6.8.0-52.52: %+v", r.Findings)
	}
}

// A version-tracking metapackage (linux-image-generic) is not a bootable
// image: even though its source version parses an ABI, it must not validate
// image-less userspace leftovers at that ABI into a kernel-exposure finding.
func TestBetaMetapackageIsNotAnInstalledImage(t *testing.T) {
	inv := hweInventory(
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
