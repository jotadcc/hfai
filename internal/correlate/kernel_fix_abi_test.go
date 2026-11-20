package correlate

// Every KernelInfo, threshold and publication in this file is SYNTHETIC. The
// shapes (uname releases, linux-image-* names, "0:<upstream>-<abi>"
// thresholds, "<upstream>-<abi>.<upload>" source versions) mirror a real
// Ubuntu 24.04 host and the noble OVAL feed, but the values are test
// constructions, not captures.

import (
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/system"
)

func TestRebootRequiredForABI(t *testing.T) {
	const fix = "0:6.8.0-149"
	cases := []struct {
		name    string
		running string
		newest  string
		fix     string
		want    *bool
	}{
		{"newer installed kernel carries the fix", "6.8.0-147-generic", "linux-image-6.8.0-149-generic", fix, ptrBool(true)},
		{"newer installed kernel above the fix", "6.8.0-147-generic", "linux-image-6.8.0-150-generic", fix, ptrBool(true)},
		{"unsigned image carries the fix", "6.8.0-147-generic", "linux-image-unsigned-6.8.0-149-generic", fix, ptrBool(true)},
		{"newer installed kernel still below the fix", "6.8.0-147-generic", "linux-image-6.8.0-148-generic", fix, ptrBool(false)},
		{"only the running kernel installed", "6.8.0-147-generic", "linux-image-6.8.0-147-generic", fix, ptrBool(false)},
		{"arch-qualified package name", "6.8.0-147-generic", "linux-image-6.8.0-149-generic:amd64", fix, ptrBool(true)},
		{"image for another architecture", "6.8.0-147-generic", "linux-image-6.8.0-149-generic:arm64", fix, nil},
		{"multi-part flavor", "6.8.0-147-generic-64k", "linux-image-6.8.0-149-generic-64k", fix, ptrBool(true)},
		{"different flavor is not assumed", "6.8.0-147-generic", "linux-image-6.8.0-149-lowlatency", fix, nil},
		{"no newest image recorded", "6.8.0-147-generic", "", fix, nil},
		{"newest is not a kernel image", "6.8.0-147-generic", "linux-headers-6.8.0-149-generic", fix, nil},
		{"unparsable newest image", "6.8.0-147-generic", "linux-image-generic", fix, nil},
		{"unparsable running release", "malformed", "linux-image-6.8.0-149-generic", fix, nil},
		{"running release without flavor", "6.8.0-147", "linux-image-6.8.0-149-generic", fix, nil},
		{"unparsable threshold", "6.8.0-147-generic", "linux-image-6.8.0-149-generic", "0:6.8.0_149", nil},
		{"running already at the threshold", "6.8.0-149-generic", "linux-image-6.8.0-149-generic", fix, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := system.KernelInfo{Running: tc.running, InstalledNewestBinaryPackage: tc.newest}
			got := rebootRequiredForABI(k, "amd64", tc.fix)
			if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
				t.Fatalf("rebootRequiredForABI = %v, want %v", fmtBoolPtr(got), fmtBoolPtr(tc.want))
			}
		})
	}
}

func TestRebootRequiredUsesKernelABIOnlyWithoutFixedVersion(t *testing.T) {
	inv := kcInventory("", &system.KernelInfo{
		Running:                      "6.8.0-147-generic",
		ResolvedSourcePackage:        "linux-signed",
		ResolvedSourceVersion:        "6.8.0-147.147",
		InstalledNewestBinaryPackage: "linux-image-6.8.0-149-generic",
	}, nil)

	f := Finding{Exposure: VulnerableFixAvailable, FixedKernelABI: "0:6.8.0-149"}
	if got := rebootRequired(&f, inv); got == nil || !*got {
		t.Fatalf("ABI-only fix: RebootRequired = %v, want true", fmtBoolPtr(got))
	}

	// With no fix evidence at all it stays unchecked.
	f = Finding{Exposure: VulnerableFixAvailable}
	if got := rebootRequired(&f, inv); got != nil {
		t.Fatalf("no fix evidence: RebootRequired = %v, want nil", *got)
	}

	// A no-fix exposure has nothing to reboot into, ABI or not.
	f = Finding{Exposure: VulnerableNoFix}
	if got := rebootRequired(&f, inv); got == nil || *got {
		t.Fatalf("no fix: RebootRequired = %v, want false", fmtBoolPtr(got))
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
