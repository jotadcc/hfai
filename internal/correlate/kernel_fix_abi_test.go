package correlate

// Every KernelInfo, threshold and publication in this file is SYNTHETIC. The
// shapes (uname releases, linux-image-* names, "0:<upstream>-<abi>"
// thresholds, "<upstream>-<abi>.<upload>" source versions) mirror a real
// Ubuntu 24.04 host and the noble OVAL feed, but the values are test
// constructions, not captures.

import (
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

func TestRebootRequiredForFix(t *testing.T) {
	abiFix := fixTarget{kernelABI: "0:6.8.0-149"}
	cases := []struct {
		name    string
		running string
		images  []string // installed linux-image-* package names besides the running one
		target  fixTarget
		want    *bool
	}{
		{"newer image carries the fix", "6.8.0-147-generic", []string{"linux-image-6.8.0-149-generic"}, abiFix, ptrBool(true)},
		{"newer image above the fix", "6.8.0-147-generic", []string{"linux-image-6.8.0-150-generic"}, abiFix, ptrBool(true)},
		{"unsigned image carries the fix", "6.8.0-147-generic", []string{"linux-image-unsigned-6.8.0-149-generic"}, abiFix, ptrBool(true)},
		{"newer image still below the fix", "6.8.0-147-generic", []string{"linux-image-6.8.0-148-generic"}, abiFix, ptrBool(false)},
		{"only the running kernel installed", "6.8.0-147-generic", nil, abiFix, ptrBool(false)},
		{"host-arch qualified image", "6.8.0-147-generic", []string{"linux-image-6.8.0-149-generic:amd64"}, abiFix, ptrBool(true)},
		{"image for another architecture does not count", "6.8.0-147-generic", []string{"linux-image-6.8.0-149-generic:arm64"}, abiFix, ptrBool(false)},
		{"another flavor does not count", "6.8.0-147-generic", []string{"linux-image-6.8.0-149-lowlatency"}, abiFix, ptrBool(false)},
		{"multi-part flavor", "6.8.0-147-generic-64k", []string{"linux-image-6.8.0-149-generic-64k"}, abiFix, ptrBool(true)},
		{"unparsable running release", "malformed", []string{"linux-image-6.8.0-149-generic"}, abiFix, nil},
		{"unparsable threshold", "6.8.0-147-generic", []string{"linux-image-6.8.0-149-generic"}, fixTarget{kernelABI: "0:6.8.0_149"}, nil},
		{"running already at the threshold", "6.8.0-149-generic", nil, abiFix, nil},
		{"unresolved fix", "6.8.0-147-generic", []string{"linux-image-6.8.0-149-generic"}, fixTarget{unresolved: true}, nil},
		{"no fix evidence", "6.8.0-147-generic", []string{"linux-image-6.8.0-149-generic"}, fixTarget{}, nil},
		{"version and ABI met by the same image", "6.8.0-147-generic", []string{"linux-image-6.8.0-149-generic"}, fixTarget{version: "6.8.0-149.149", kernelABI: "0:6.8.0-149"}, ptrBool(true)},
		{"image meets the ABI but not the version", "6.8.0-147-generic", []string{"linux-image-6.8.0-149-generic"}, fixTarget{version: "6.8.0-149.150", kernelABI: "0:6.8.0-149"}, ptrBool(false)},
		// The version is reached only by another flavor's image and the ABI only
		// by the running flavor's: no single bootable image satisfies both.
		{"evidence split across two images", "6.8.0-147-generic", []string{"linux-image-6.8.0-149-generic", "linux-image-6.8.0-150-lowlatency"}, fixTarget{version: "6.8.0-150.150", kernelABI: "0:6.8.0-149"}, ptrBool(false)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var pkgs []dpkg.ResolvedPackage
			if _, _, ok := splitKernelRelease(tc.running); ok {
				pkgs = append(pkgs, synthImage(tc.running))
			}
			for _, name := range tc.images {
				base, _, _ := strings.Cut(name, ":")
				img := synthImage(strings.TrimPrefix(strings.TrimPrefix(base, "linux-image-"), "unsigned-"))
				img.BinaryPackage = name // keeps the unsigned- prefix and any arch qualifier
				pkgs = append(pkgs, img)
			}
			inv := inventory.Inventory{Arch: "amd64", Kernel: system.KernelInfo{Running: tc.running, ResolvedSourcePackage: "linux-signed"}, Packages: pkgs}
			if got := rebootRequiredForFix(tc.target, inv); fmtBoolPtr(got) != fmtBoolPtr(tc.want) {
				t.Fatalf("rebootRequiredForFix = %s, want %s", fmtBoolPtr(got), fmtBoolPtr(tc.want))
			}
		})
	}
}

// With a resolved kernel but no eligible image installed (headers only, or
// images of another flavor or architecture), reboot-required is unknown.
func TestRebootRequiredNoEligibleImage(t *testing.T) {
	target := fixTarget{kernelABI: "0:6.8.0-149"}
	for name, pkgs := range map[string][]dpkg.ResolvedPackage{
		"no packages":  nil,
		"headers only": {{BinaryPackage: "linux-headers-6.8.0-149", SourcePackage: "linux", SourceVersion: "6.8.0-149.149"}},
		"other flavor": {synthImage("6.8.0-149-lowlatency")},
		"other arch":   {{BinaryPackage: "linux-image-6.8.0-149-generic:arm64", SourcePackage: "linux-signed", SourceVersion: "6.8.0-149.149"}},
	} {
		t.Run(name, func(t *testing.T) {
			inv := inventory.Inventory{Arch: "amd64", Kernel: system.KernelInfo{Running: "6.8.0-147-generic", ResolvedSourcePackage: "linux-signed"}, Packages: pkgs}
			if got := rebootRequiredForFix(target, inv); got != nil {
				t.Fatalf("RebootRequired = %v, want nil", *got)
			}
		})
	}
}

func TestRebootRequiredByExposure(t *testing.T) {
	inv := inventory.Inventory{Arch: "amd64", Kernel: system.KernelInfo{Running: "6.8.0-147-generic", ResolvedSourcePackage: "linux-signed"}, Packages: []dpkg.ResolvedPackage{synthImage("6.8.0-147-generic"), synthImage("6.8.0-149-generic")}}
	for _, tc := range []struct {
		name string
		f    Finding
		want *bool
	}{
		{"ABI-only fix installed", Finding{Exposure: VulnerableFixAvailable, FixedKernelABI: "0:6.8.0-149"}, ptrBool(true)},
		{"no fix evidence", Finding{Exposure: VulnerableFixAvailable}, nil},
		{"unresolved fix voids an installed version", Finding{Exposure: VulnerableFixAvailable, FixedVersion: "6.8.0-149.149", fixUnverifiable: true}, nil},
		{"no fix to reboot into", Finding{Exposure: VulnerableNoFix}, ptrBool(false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rebootRequired(&tc.f, inv); fmtBoolPtr(got) != fmtBoolPtr(tc.want) {
				t.Fatalf("RebootRequired = %s, want %s", fmtBoolPtr(got), fmtBoolPtr(tc.want))
			}
		})
	}
}

func TestRemediationForKernelABI(t *testing.T) {
	target := fixTarget{kernelABI: "0:6.8.0-149"}
	cases := []struct {
		name       string
		evidence   RemediationEvidence
		wantStatus RemediationStatus
		wantDetail string
	}{
		{"evidence not checked", RemediationEvidence{}, RemediationUnknown, "remediation evidence not available"},
		{"publication at the fix ABI in an enabled pocket", RemediationEvidence{Checked: true, Published: []PublishedSource{
			{Version: "6.8.0-149.149", Pocket: "Updates", Status: "Published"},
		}}, RemediationNoVerifiedPath, "publication found; host candidate not verified"},
		{"publication only in a disabled pocket", RemediationEvidence{Checked: true, Published: []PublishedSource{
			{Version: "6.8.0-149.149", Pocket: "Proposed", Status: "Published"},
		}}, RemediationPublishedNotEnabled, "not enabled by default"},
		{"only older publications", RemediationEvidence{Checked: true, Published: []PublishedSource{
			{Version: "6.8.0-148.148", Pocket: "Updates", Status: "Published"},
		}}, RemediationNoVerifiedPath, "no published fixed version found"},
		{"unparsable publication is ignored", RemediationEvidence{Checked: true, Published: []PublishedSource{
			{Version: "not-a-version", Pocket: "Updates", Status: "Published"},
		}}, RemediationNoVerifiedPath, "no published fixed version found"},
		{"superseded publication is ignored", RemediationEvidence{Checked: true, Published: []PublishedSource{
			{Version: "6.8.0-149.149", Pocket: "Updates", Status: "Superseded"},
		}}, RemediationNoVerifiedPath, "no published fixed version found"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := remediationFor(VulnerableFixAvailable, target, nil, tc.evidence)
			if got.Status != tc.wantStatus {
				t.Errorf("status = %q, want %q", got.Status, tc.wantStatus)
			}
			if !strings.Contains(got.Detail, tc.wantDetail) {
				t.Errorf("detail %q missing %q", got.Detail, tc.wantDetail)
			}
			if !strings.Contains(got.Detail, "kernel fix in ABI 0:6.8.0-149 or later") {
				t.Errorf("detail %q does not name the kernel fix ABI", got.Detail)
			}
		})
	}

	t.Run("REQUIRES_PRO keeps the kernel fix ABI", func(t *testing.T) {
		esm := []candidate{{adv: Advisory{Source: "osv", Ecosystem: "Ubuntu:Pro:24.04:LTS", FixedVersion: "6.8.0-149.149+esm1"}, cls: classification{state: VulnerableFixAvailable}}}
		got := remediationFor(VulnerableFixAvailable, target, esm, RemediationEvidence{Checked: true})
		if got.Status != RemediationRequiresPro || !strings.Contains(got.Detail, "kernel fix in ABI 0:6.8.0-149 or later") {
			t.Errorf("remediation = %+v", got)
		}
	})

	t.Run("REQUIRES_PRO needs a Pro fix that reaches the ABI", func(t *testing.T) {
		low := []candidate{{adv: Advisory{Source: "osv", Ecosystem: "Ubuntu:Pro:24.04:LTS", FixedVersion: "6.8.0-148.148+esm1"}, cls: classification{state: VulnerableFixAvailable}}}
		if got := remediationFor(VulnerableFixAvailable, target, low, RemediationEvidence{Checked: true}); got.Status == RemediationRequiresPro {
			t.Errorf("Pro fix below the ABI must not gate: %+v", got)
		}
		bad := []candidate{{adv: Advisory{Source: "osv", Ecosystem: "Ubuntu:Pro:24.04:LTS", FixedVersion: "6.8.0_149"}, cls: classification{state: Unknown}}}
		if got := remediationFor(Unknown, fixTarget{}, bad, RemediationEvidence{Checked: true}); got.Status == RemediationRequiresPro {
			t.Errorf("unparsable Pro version must not gate: %+v", got)
		}
	})

	t.Run("unresolved kernel fix is never verified by a publication", func(t *testing.T) {
		ev := RemediationEvidence{Checked: true, Published: []PublishedSource{{Version: "6.8.0-149.149", Pocket: "Updates", Status: "Published"}}}
		got := remediationFor(VulnerableFixAvailable, fixTarget{version: "6.8.0-149.149", unresolved: true}, nil, ev)
		if got.Status != RemediationNoVerifiedPath || !strings.Contains(got.Detail, "kernel fix ABI could not be determined") || strings.Contains(got.Detail, "publication found") {
			t.Errorf("remediation = %+v", got)
		}
	})

	t.Run("a source fixed version takes precedence and is not relabelled", func(t *testing.T) {
		got := remediationFor(VulnerableFixAvailable, fixTarget{version: "6.8.0-149.149", kernelABI: "0:6.8.0-149"}, nil, RemediationEvidence{})
		if strings.Contains(got.Detail, "kernel fix in ABI") {
			t.Errorf("detail %q should not mention the ABI when a fixed version exists", got.Detail)
		}
	})
}

func TestPickFixedKernelABINeverBorrowsFromLessConservativeState(t *testing.T) {
	noFix := candidate{adv: Advisory{Source: "oval"}, cls: classification{state: VulnerableNoFix}}
	fixAvail := candidate{adv: Advisory{Source: "oval", FixedKernelABI: "0:6.8.0-149"}, cls: classification{state: VulnerableFixAvailable}}
	if got := pickFixedKernelABI(noFix, []candidate{noFix, fixAvail}); got != "" {
		t.Errorf("no-fix winner borrowed ABI %q", got)
	}
	sameState := candidate{adv: Advisory{Source: "osv"}, cls: classification{state: VulnerableFixAvailable}}
	if got := pickFixedKernelABI(sameState, []candidate{sameState, fixAvail}); got != "0:6.8.0-149" {
		t.Errorf("same-state ABI = %q, want 0:6.8.0-149", got)
	}
}

func fmtBoolPtr(b *bool) string {
	if b == nil {
		return "nil"
	}
	if *b {
		return "true"
	}
	return "false"
}
