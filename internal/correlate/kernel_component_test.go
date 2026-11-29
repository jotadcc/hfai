package correlate

// Every inventory and FeedSet in this file is SYNTHETIC. The package naming
// patterns (linux, linux-signed, linux-meta, linux-base, linux-firmware and
// the linux-image-/linux-headers- binaries) mirror a real Ubuntu 24.04 host so
// the running-kernel component logic is exercised the way it runs in
// production, but the advisories, CVE IDs (CVE-SYNTHETIC-*) and version
// strings are test constructions, not captures.

import (
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

func kcInventory(running string, override *system.KernelInfo, pkgs []dpkg.ResolvedPackage) inventory.Inventory {
	inv := inventory.Inventory{
		Release:  system.OSRelease{VersionCodename: "noble"},
		Arch:     "amd64",
		Packages: pkgs,
	}
	if override != nil {
		inv.Kernel = *override
	} else {
		inv.Kernel = dpkg.ResolveKernel(running, pkgs)
	}
	return inv
}

// kcWant is one assertion about a (CVE, source package, installed version)
// finding in the correlated result.
type kcWant struct {
	cve, pkg, ver string
	exposure      ExposureState // "" => not checked
	source        string        // "" => not checked
	annoSubstr    []string      // each must appear in some annotation
	absent        bool          // true => no finding may match (cve,pkg,ver)
}

func TestMergeRunningKernelComponent(t *testing.T) {
	const runningVer = "6.8.0-147.147"

	// kernelPkgs returns the two installed packages that place the running
	// kernel under source "linux" (headers/tools/libc-dev) and "linux-signed"
	// (the booted image), exactly the split that drives the double count.
	kernelPkgs := func() []dpkg.ResolvedPackage {
		return []dpkg.ResolvedPackage{
			{BinaryPackage: "linux-headers-6.8.0-147", SourcePackage: "linux", SourceVersion: runningVer, BinaryVersion: runningVer},
			{BinaryPackage: "linux-image-6.8.0-147-generic", SourcePackage: "linux-signed", SourceVersion: runningVer, BinaryVersion: runningVer},
		}
	}

	cases := []struct {
		name         string
		running      string
		override     *system.KernelInfo
		pkgs         []dpkg.ResolvedPackage
		advisories   map[string][]Advisory
		wants        []kcWant
		wantCVECount map[string]int // findings per CVE across the whole result
		// nonRunningBins lists binary image names that must appear in
		// Result.NonRunningKernelImages (installed images other than the running
		// one, informational only — maintainer decision F7).
		nonRunningBins []string
	}{
		{
			name:    "osv linux and oval linux-signed same CVE merge into one",
			running: "6.8.0-147-generic",
			pkgs:    kernelPkgs(),
			advisories: map[string][]Advisory{
				"linux":        {{CVE: "CVE-SYNTHETIC-0001", SourcePackage: "linux", Status: "released", FixedVersion: "6.8.0-149.149", Source: "osv"}},
				"linux-signed": {{CVE: "CVE-SYNTHETIC-0001", SourcePackage: "linux-signed", Status: "released", FixedVersion: "6.8.0-149.149", Source: "oval"}},
			},
			wants: []kcWant{
				// Alias-keyed linux (OSV) evidence is fed into the running-kernel
				// candidate set and merged with the signed image (OVAL) there, so
				// the finding is already one component under linux-signed.
				{cve: "CVE-SYNTHETIC-0001", pkg: "linux-signed", ver: runningVer, exposure: VulnerableFixAvailable, source: "osv+oval"},
				{cve: "CVE-SYNTHETIC-0001", pkg: "linux", ver: runningVer, absent: true},
			},
			wantCVECount: map[string]int{"CVE-SYNTHETIC-0001": 1},
		},
		{
			name:    "conflicting states keep the most conservative",
			running: "6.8.0-147-generic",
			pkgs:    kernelPkgs(),
			advisories: map[string][]Advisory{
				"linux":        {{CVE: "CVE-SYNTHETIC-0002", SourcePackage: "linux", Status: "released", FixedVersion: "6.8.0-149.149", Source: "osv"}},
				"linux-signed": {{CVE: "CVE-SYNTHETIC-0002", SourcePackage: "linux-signed", Status: "needed", Source: "oval"}},
			},
			wants: []kcWant{
				{cve: "CVE-SYNTHETIC-0002", pkg: "linux-signed", ver: runningVer, exposure: VulnerableNoFix, source: "osv+oval", annoSubstr: []string{"cross-source conflict", "osv=VULNERABLE_FIX_AVAILABLE", "oval=VULNERABLE_NO_FIX"}},
			},
			wantCVECount: map[string]int{"CVE-SYNTHETIC-0002": 1},
		},
		{
			name:    "a clean reading never downgrades a vulnerable one",
			running: "6.8.0-147-generic",
			pkgs:    kernelPkgs(),
			advisories: map[string][]Advisory{
				"linux":        {{CVE: "CVE-SYNTHETIC-0003", SourcePackage: "linux", Status: "not-affected", Source: "osv"}},
				"linux-signed": {{CVE: "CVE-SYNTHETIC-0003", SourcePackage: "linux-signed", Status: "released", FixedVersion: "6.8.0-149.149", Source: "oval"}},
			},
			wants: []kcWant{
				{cve: "CVE-SYNTHETIC-0003", pkg: "linux-signed", ver: runningVer, exposure: VulnerableFixAvailable, source: "osv+oval"},
			},
			wantCVECount: map[string]int{"CVE-SYNTHETIC-0003": 1},
		},
		{
			name:    "different ABI is not merged and the non-running image is not scored",
			running: "6.8.0-147-generic",
			pkgs: append(kernelPkgs(),
				// A second kernel image for a newer ABI installed alongside the
				// running kernel (a genuine distinct image, not a userspace leftover).
				dpkg.ResolvedPackage{BinaryPackage: "linux-image-6.8.0-150-generic", SourcePackage: "linux", SourceVersion: "6.8.0-150.150", BinaryVersion: "6.8.0-150.150"}),
			advisories: map[string][]Advisory{
				// Keyed under "linux" => applies to the non-running 6.8.0-150 ABI.
				"linux":        {{CVE: "CVE-SYNTHETIC-0004", SourcePackage: "linux", Status: "released", FixedVersion: "6.8.0-151.151", Source: "osv"}},
				"linux-signed": {{CVE: "CVE-SYNTHETIC-0004", SourcePackage: "linux-signed", Status: "released", FixedVersion: "6.8.0-149.149", Source: "oval"}},
			},
			wants: []kcWant{
				// The running-ABI "linux" (headers) finding merges into the booted
				// image's source and is scored. The non-running 6.8.0-150 image is
				// not scored at all (maintainer decision F7, docs/scoring.md
				// §Running kernel is the only scored kernel image): no finding at its
				// own version, only an informational listing.
				{cve: "CVE-SYNTHETIC-0004", pkg: "linux-signed", ver: runningVer, exposure: VulnerableFixAvailable, source: "osv+oval"},
				{cve: "CVE-SYNTHETIC-0004", pkg: "linux", ver: "6.8.0-150.150", absent: true},
			},
			wantCVECount:   map[string]int{"CVE-SYNTHETIC-0004": 1},
			nonRunningBins: []string{"linux-image-6.8.0-150-generic"},
		},
		{
			name: "unparsable running ABI: fail closed to UNKNOWN, image informational",
			// SYNTHETIC: neither the uname nor the resolved source version carry a
			// parseable ABI, so the running kernel image cannot be identified among
			// the installed images. Per AGENTS.md the running kernel fails closed to
			// a single UNKNOWN finding (never silently clean or scored against a
			// guess), and the installed image — which cannot be confirmed as the
			// running one — is listed informationally, not scored. So CVE-SYNTHETIC-0005
			// produces no scored row.
			override: &system.KernelInfo{
				Running:               "nonversion",
				ResolvedSourcePackage: "linux-signed",
				ResolvedSourceVersion: "nonversion",
			},
			pkgs: kernelPkgs(),
			advisories: map[string][]Advisory{
				"linux":        {{CVE: "CVE-SYNTHETIC-0005", SourcePackage: "linux", Status: "released", FixedVersion: "6.8.0-149.149", Source: "osv"}},
				"linux-signed": {{CVE: "CVE-SYNTHETIC-0005", SourcePackage: "linux-signed", Status: "released", FixedVersion: "6.8.0-149.149", Source: "oval"}},
			},
			wants: []kcWant{
				{cve: "CVE-SYNTHETIC-0005", pkg: "linux-signed", ver: runningVer, absent: true},
				// The fail-closed UNKNOWN finding for the running kernel (CVE "").
				{cve: "", pkg: "linux-signed", ver: "nonversion", exposure: Unknown, source: "system"},
			},
			wantCVECount:   map[string]int{"CVE-SYNTHETIC-0005": 0},
			nonRunningBins: []string{"linux-image-6.8.0-147-generic"},
		},
		{
			name:    "linux-base and linux-firmware stay separate components",
			running: "6.8.0-147-generic",
			pkgs: append(kernelPkgs(),
				dpkg.ResolvedPackage{BinaryPackage: "linux-base", SourcePackage: "linux-base", SourceVersion: "4.5ubuntu9+24.04.2", BinaryVersion: "4.5ubuntu9+24.04.2"},
				dpkg.ResolvedPackage{BinaryPackage: "linux-firmware", SourcePackage: "linux-firmware", SourceVersion: "20240318-0ubuntu1", BinaryVersion: "20240318-0ubuntu1"}),
			advisories: map[string][]Advisory{
				"linux-signed":   {{CVE: "CVE-SYNTHETIC-0006", SourcePackage: "linux-signed", Status: "released", FixedVersion: "6.8.0-149.149", Source: "oval"}},
				"linux-base":     {{CVE: "CVE-SYNTHETIC-0007", SourcePackage: "linux-base", Status: "needed", Source: "osv"}},
				"linux-firmware": {{CVE: "CVE-SYNTHETIC-0008", SourcePackage: "linux-firmware", Status: "needed", Source: "osv"}},
			},
			wants: []kcWant{
				{cve: "CVE-SYNTHETIC-0006", pkg: "linux-signed", ver: runningVer, exposure: VulnerableFixAvailable},
				{cve: "CVE-SYNTHETIC-0007", pkg: "linux-base", ver: "4.5ubuntu9+24.04.2", exposure: VulnerableNoFix, source: "osv"},
				{cve: "CVE-SYNTHETIC-0008", pkg: "linux-firmware", ver: "20240318-0ubuntu1", exposure: VulnerableNoFix, source: "osv"},
			},
			wantCVECount: map[string]int{"CVE-SYNTHETIC-0007": 1, "CVE-SYNTHETIC-0008": 1},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			osv, oval := primaryUp()
			inv := kcInventory(tc.running, tc.override, tc.pkgs)
			res := Correlate(inv, FeedSet{OSV: osv, OVAL: oval, Advisories: tc.advisories})

			for cve, n := range tc.wantCVECount {
				got := 0
				for _, f := range res.Findings {
					if f.CVE == cve {
						got++
					}
				}
				if got != n {
					t.Errorf("CVE %s: got %d findings, want %d: %+v", cve, got, n, res.Findings)
				}
			}

			for _, bin := range tc.nonRunningBins {
				found := false
				for _, img := range res.NonRunningKernelImages {
					if img.BinaryPackage == bin {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("non-running image %q must be listed informationally: %+v", bin, res.NonRunningKernelImages)
				}
			}

			for _, w := range tc.wants {
				var found *Finding
				for i := range res.Findings {
					f := res.Findings[i]
					if f.CVE == w.cve && f.SourcePackage == w.pkg && f.InstalledVersion == w.ver {
						found = &res.Findings[i]
						break
					}
				}
				if w.absent {
					if found != nil {
						t.Errorf("finding for %s/%s/%s should be absent (merged away), got %+v", w.cve, w.pkg, w.ver, *found)
					}
					continue
				}
				if found == nil {
					t.Fatalf("no finding for %s/%s/%s in %+v", w.cve, w.pkg, w.ver, res.Findings)
				}
				if w.exposure != "" && found.Exposure != w.exposure {
					t.Errorf("%s/%s: exposure = %q, want %q", w.cve, w.pkg, found.Exposure, w.exposure)
				}
				if w.source != "" && found.Source != w.source {
					t.Errorf("%s/%s: source = %q, want %q", w.cve, w.pkg, found.Source, w.source)
				}
				for _, sub := range w.annoSubstr {
					if !annotationsContain(found.Annotations, sub) {
						t.Errorf("%s/%s: annotations %q missing %q", w.cve, w.pkg, found.Annotations, sub)
					}
				}
			}
		})
	}
}

func annotationsContain(annotations []string, sub string) bool {
	for _, a := range annotations {
		if strings.Contains(a, sub) {
			return true
		}
	}
	return false
}
