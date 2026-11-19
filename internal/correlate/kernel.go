package correlate

import (
	"fmt"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"strings"
)

// kernelFindings produces the findings that are specific to the running
// kernel. If the running kernel could not be resolved to an installed source
// package/version, it emits a single UNKNOWN finding so the kernel is never
// silently read as clean. When it is resolved, exposure findings for the
// running kernel are produced by the main package loop in Correlate (which
// calls annotateRunningKernel on them); this function only covers the
// unresolved case.
func kernelFindings(inv inventory.Inventory, _ FeedSet) []Finding {
	if inv.Kernel.ResolvedSourcePackage != "" && inv.Kernel.ResolvedSourceVersion != "" {
		return nil
	}
	detail := "running kernel could not be resolved to an installed source package; exposure is unknown, not clean"
	if inv.Kernel.Running != "" {
		detail = fmt.Sprintf("running kernel %q could not be resolved to an installed source package; exposure is unknown, not clean", inv.Kernel.Running)
	}
	return []Finding{{
		SourcePackage:    kernelPackageLabel(inv),
		InstalledVersion: inv.Kernel.ResolvedSourceVersion,
		Exposure:         Unknown,
		ExposureDetail:   detail,
		Source:           "system",
		Remediation:      Remediation{Status: RemediationUnknown, Detail: "kernel unresolved; remediation not assessable"},
	}}
}

func kernelPackageLabel(inv inventory.Inventory) string {
	if inv.Kernel.ResolvedSourcePackage != "" {
		return inv.Kernel.ResolvedSourcePackage
	}
	if inv.Kernel.RunningBinaryPackage != "" {
		return inv.Kernel.RunningBinaryPackage
	}
	return "linux"
}

// annotateRunningKernel adds reboot-required and Livepatch context to a
// finding for the running kernel's (source package, version) pair.
//
// RebootRequired is true only when the running kernel is exposed but a newer
// installed kernel of the same source package already carries the fix (so a
// reboot would resolve it); false when determinable otherwise; left nil only
// if it could not be determined. Livepatch is reported from LivepatchApplied
// only when that field is non-nil and backed by data — otherwise the detail
// states the status is unknown and no mitigation is claimed.
func annotateRunningKernel(f *Finding, inv inventory.Inventory, _ FeedSet) {
	f.RebootRequired = rebootRequired(f, inv)
	f.Annotations = append(f.Annotations, livepatchDetail(inv.Kernel.LivepatchApplied))
}

func rebootRequired(f *Finding, inv inventory.Inventory) *bool {
	switch f.Exposure {
	case VulnerableFixAvailable:
		// A fix exists. Determine whether a newer installed kernel of the same
		// source package already carries it (reboot pending) or not.
		if f.FixedVersion == "" {
			return nil
		}
		newest := newestInstalledSourceVersion(inv.Packages, inv.Kernel.ResolvedSourcePackage)
		if newest == "" {
			return nil
		}
		cmp, err := compareVersions(newest, f.FixedVersion)
		if err != nil {
			return nil
		}
		b := cmp >= 0 // newest installed meets the fix but the running one does not
		return &b
	case VulnerableNoFix, VulnerableDeferred, IgnoredNoFix, Pending:
		// No installed fix to reboot into.
		b := false
		return &b
	case NotExposed:
		// Fix already running (or not affected).
		b := false
		return &b
	default:
		return nil
	}
}

// newestInstalledSourceVersion returns the highest validly-comparable source
// version installed for srcPackage, or "" if none.
func newestInstalledSourceVersion(pkgs []dpkg.ResolvedPackage, srcPackage string) string {
	newest := ""
	for _, p := range pkgs {
		if !strings.HasPrefix(p.BinaryPackage, "linux-image-") || p.SourcePackage != srcPackage {
			continue
		}
		if p.SourceVersion == "" || validateDebianVersion(p.SourceVersion) != nil {
			return ""
		}
		if newest == "" {
			newest = p.SourceVersion
			continue
		}
		cmp, err := compareVersions(p.SourceVersion, newest)
		if err != nil {
			return ""
		}
		if cmp > 0 {
			newest = p.SourceVersion
		}
	}
	return newest
}

func livepatchDetail(applied *bool) string {
	switch {
	case applied == nil:
		return "livepatch status unknown; no mitigation assumed"
	case *applied:
		return "livepatch reported applied; not treated as changing exposure here"
	default:
		return "no livepatch applied"
	}
}

func appendDetail(detail, note string) string {
	if detail == "" {
		return note
	}
	return detail + "; " + note
}
