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
