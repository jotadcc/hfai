package correlate

import (
	"fmt"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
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
		// A fix exists. Determine whether a newer installed kernel already
		// carries it (reboot pending) or not. With both a source fixed version
		// and a kernel fix ABI, the installed kernel must reach both.
		var parts []*bool
		if f.FixedVersion != "" {
			parts = append(parts, rebootRequiredForVersion(f.FixedVersion, inv))
		}
		if f.FixedKernelABI != "" {
			parts = append(parts, rebootRequiredForABI(inv.Kernel, inv.Arch, f.FixedKernelABI))
		}
		return allOf(parts)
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

// rebootRequiredForVersion reports whether the newest installed kernel image
// of the running kernel's source package reaches fixedVersion; nil when that
// cannot be determined.
func rebootRequiredForVersion(fixedVersion string, inv inventory.Inventory) *bool {
	newest := newestInstalledSourceVersion(inv.Packages, inv.Kernel.ResolvedSourcePackage)
	if newest == "" {
		return nil
	}
	cmp, err := compareVersions(newest, fixedVersion)
	if err != nil {
		return nil
	}
	b := cmp >= 0
	return &b
}

// allOf combines independent reboot checks: false if any is false, nil if
// none is false but any is undetermined (or there are none), else true.
func allOf(parts []*bool) *bool {
	if len(parts) == 0 {
		return nil
	}
	undetermined := false
	for _, p := range parts {
		if p == nil {
			undetermined = true
			continue
		}
		if !*p {
			b := false
			return &b
		}
	}
	if undetermined {
		return nil
	}
	b := true
	return &b
}

// rebootRequiredForABI decides reboot-required for a running-kernel finding
// whose fix is known only as an OVAL ABI threshold (e.g. "0:6.8.0-149"). It
// is true when the newest installed kernel image is the running kernel's
// flavor and its ABI reaches the threshold; false when it does not. It
// returns nil whenever that cannot be established: no newest image recorded,
// an unparsable image name or threshold, a different flavor (the threshold
// was evaluated for the running flavor only), or an image qualified with an
// architecture other than the host's (it could not boot here).
func rebootRequiredForABI(k system.KernelInfo, hostArch, fixABI string) *bool {
	runABI, runFlavor, ok := splitKernelRelease(k.Running)
	if !ok {
		return nil
	}
	name, pkgArch, qualified := strings.Cut(k.InstalledNewestBinaryPackage, ":")
	if qualified && (hostArch == "" || pkgArch != hostArch) {
		return nil
	}
	rel := strings.TrimPrefix(name, "linux-image-")
	if rel == name {
		return nil
	}
	rel = strings.TrimPrefix(rel, "unsigned-")
	newABI, newFlavor, ok := splitKernelRelease(rel)
	if !ok || newFlavor != runFlavor {
		return nil
	}
	if cmp, err := compareVersions(runABI, fixABI); err != nil || cmp >= 0 {
		// The running kernel already meets the threshold (inconsistent with an
		// exposed finding) or cannot be compared: do not guess.
		return nil
	}
	cmp, err := compareVersions(newABI, fixABI)
	if err != nil {
		return nil
	}
	b := cmp >= 0
	return &b
}

// splitKernelRelease splits a kernel release such as "6.8.0-149-generic" into
// its upstream+ABI ("6.8.0-149") and flavor ("generic"). ok is false when
// either part is missing.
func splitKernelRelease(rel string) (abi, flavor string, ok bool) {
	abi, ok = kernelABI(rel)
	if !ok || len(rel) <= len(abi)+1 || rel[len(abi)] != '-' {
		return "", "", false
	}
	return abi, rel[len(abi)+1:], true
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
