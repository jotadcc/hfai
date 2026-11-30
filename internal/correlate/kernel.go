package correlate

import (
	"fmt"
	"github.com/jotadcc/hfai/internal/inventory"
	"strings"
)

// runningKernelABI resolves the running kernel's upstream+ABI identifier from
// the uname, falling back to the resolved source version. ok is false when
// neither carries a parseable ABI, in which case the running kernel image
// cannot be identified among the installed images and the kernel must fail
// closed to UNKNOWN rather than be read as clean or scored against a guess.
func runningKernelABI(inv inventory.Inventory) (string, bool) {
	if abi, ok := kernelABI(inv.Kernel.Running); ok {
		return abi, true
	}
	return kernelABI(inv.Kernel.ResolvedSourceVersion)
}

// runningKernelImageInstalled reports whether inv.Kernel.RunningBinaryPackage
// names an installed bootable kernel image binary whose source package and
// version equal the resolved running-kernel source package and version. Only
// then is the running kernel positively resolved to a single scorable image:
// the running binary identity is what tells the running image apart from a
// sibling flavor built from the same source version (e.g.
// linux-image-...-generic next to a running linux-image-...-generic-64k).
//
// dpkg.ResolveKernel sets RunningBinaryPackage, ResolvedSourcePackage and
// ResolvedSourceVersion together from the same installed linux-image package,
// so a consistent inventory always satisfies this. When it does not — the
// running binary is unset, or names a package that is not an installed image at
// the resolved source version — the running kernel fails closed to its UNKNOWN
// finding (kernelFindings) and every installed image stays informational,
// exactly as when the source itself is unresolved.
func runningKernelImageInstalled(inv inventory.Inventory) bool {
	src := inv.Kernel.ResolvedSourcePackage
	ver := inv.Kernel.ResolvedSourceVersion
	bin, _, _ := strings.Cut(inv.Kernel.RunningBinaryPackage, ":")
	if src == "" || ver == "" || bin == "" {
		return false
	}
	for _, p := range inv.Packages {
		if !isKernelImageBinary(p.BinaryPackage) || p.SourcePackage != src || p.SourceVersion != ver {
			continue
		}
		if name, _, _ := strings.Cut(p.BinaryPackage, ":"); name == bin {
			return true
		}
	}
	return false
}

// kernelFindings produces the fail-closed finding for the running kernel. Per
// the maintainer decision (docs/scoring.md §Running kernel is the only scored
// kernel image) only the running kernel image is scored; its exposure findings
// are produced by the main package loop in Correlate (which calls
// annotateRunningKernel on them). This function covers the case where the
// running kernel cannot be positively resolved to a scorable image — its source
// package/version is missing, neither the uname nor that version carries a
// parseable ABI, or the running binary does not identify an installed image at
// that source version (runningKernelImageInstalled) — by emitting a single
// UNKNOWN finding so the running kernel's risk stays visible and is never
// silently read as clean. Other installed images remain informational
// (Result.NonRunningKernelImages) in that case. The resolved/unresolved split
// here matches kernelKnown in Correlate, so the two never disagree.
func kernelFindings(inv inventory.Inventory, _ FeedSet) []Finding {
	src := inv.Kernel.ResolvedSourcePackage
	ver := inv.Kernel.ResolvedSourceVersion
	_, abiOK := runningKernelABI(inv)
	if src != "" && ver != "" && abiOK && runningKernelImageInstalled(inv) {
		return nil
	}
	detail := "running kernel could not be resolved to an installed source package; exposure is unknown, not clean"
	switch {
	case src != "" && ver != "" && !abiOK: // resolved, but no parseable ABI to identify the image
		if inv.Kernel.Running != "" {
			detail = fmt.Sprintf("running kernel %q could not be resolved to a parseable ABI; exposure is unknown, not clean", inv.Kernel.Running)
		} else {
			detail = "running kernel could not be resolved to a parseable ABI; exposure is unknown, not clean"
		}
	case src != "" && ver != "": // resolved source+version+ABI, but the running image binary could not be identified
		if inv.Kernel.Running != "" {
			detail = fmt.Sprintf("running kernel %q could not be matched to an installed kernel image at its resolved source version; exposure is unknown, not clean", inv.Kernel.Running)
		} else {
			detail = "running kernel could not be matched to an installed kernel image at its resolved source version; exposure is unknown, not clean"
		}
	case inv.Kernel.Running != "":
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

// isKernelImageBinary reports whether a binary package name is a versioned
// bootable kernel image (signed or unsigned), e.g.
// "linux-image-6.8.0-149-generic" or
// "linux-image-unsigned-6.8.0-149-generic", ignoring any ":arch" qualifier. It
// requires a parseable release (ABI and flavor): userspace packages built from
// the same kernel source (linux-libc-dev, linux-tools-*, linux-headers-*) and
// version-tracking metapackages (linux-image-generic,
// linux-image-generic-hwe-*) are not bootable images and do not match.
func isKernelImageBinary(name string) bool {
	base, _, _ := strings.Cut(name, ":")
	rel := strings.TrimPrefix(base, "linux-image-")
	if rel == base {
		return false
	}
	rel = strings.TrimPrefix(rel, "unsigned-")
	_, _, ok := splitKernelRelease(rel)
	return ok
}

// kernelImage is a distinct installed bootable kernel image: its source
// package and version, plus the variant and ABI parsed from them.
type kernelImage struct {
	source, version, variant, abi string
}

// distinctInstalledKernelImages returns one entry per installed bootable
// kernel image, keyed by (source package, source version). Metapackages and
// userspace packages are excluded (isKernelImageBinary), as is any image whose
// source carries no kernel family or whose source version has no parseable ABI
// (it cannot be associated to an advisory by ABI).
func distinctInstalledKernelImages(inv inventory.Inventory) []kernelImage {
	seen := make(map[string]bool)
	var out []kernelImage
	for _, p := range inv.Packages {
		if !isKernelImageBinary(p.BinaryPackage) || !isKernelFamilySource(p.SourcePackage) {
			continue
		}
		abi, ok := kernelABI(p.SourceVersion)
		if !ok {
			continue
		}
		key := p.SourcePackage + "\x00" + p.SourceVersion
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, kernelImage{source: p.SourcePackage, version: p.SourceVersion, variant: kernelVariant(p.SourcePackage), abi: abi})
	}
	return out
}

// kernelSourceAliases lists the source-package names a kernel variant's
// advisories can be keyed under: the bare variant, its signed image source and
// its version-tracking metapackage source. OSV keys kernel CVEs under the
// unsigned source ("linux", "linux-hwe-6.8"), OVAL under the signed one, so an
// installed image must look up all three to find every advisory for it.
func kernelSourceAliases(variant string) []string {
	if variant == "linux" {
		return []string{"linux", "linux-signed", "linux-meta"}
	}
	suffix := strings.TrimPrefix(variant, "linux-")
	if suffix == variant {
		return []string{variant} // not a recognized linux- variant
	}
	return []string{variant, "linux-signed-" + suffix, "linux-meta-" + suffix}
}

// advisoriesForKernelImage gathers every advisory that applies to one installed
// kernel image: the source-keyed advisories under each of its variant's
// aliases, plus any advisory keyed directly to the image binary itself
// (not headers, tools or other userspace packages of the same source). Each is re-keyed to the image's own source package so
// candidatesForPackage accepts it and the finding is reported against the
// installed image at its own version.
func advisoriesForKernelImage(img kernelImage, inv inventory.Inventory, feeds FeedSet) []Advisory {
	var out []Advisory
	for _, alias := range kernelSourceAliases(img.variant) {
		for _, a := range feeds.Advisories[alias] {
			a.SourcePackage = img.source
			out = append(out, a)
		}
	}
	for _, p := range inv.Packages {
		if p.SourcePackage != img.source || p.SourceVersion != img.version || !isKernelImageBinary(p.BinaryPackage) {
			continue
		}
		for _, a := range feeds.Advisories[p.BinaryPackage] {
			if a.BinaryPackage == p.BinaryPackage {
				a.SourcePackage = img.source
				a.BinaryVersion = p.BinaryVersion
				out = append(out, a)
			}
		}
	}
	return out
}

// kernelImageBinaries lists the distinct bootable kernel-image binary package
// names installed for one (source package, source version) pair, with any
// ":arch" qualifier stripped, in first-seen order. One source version can build
// several image flavors (e.g. generic and generic-64k), so an image may have
// more than one binary name.
func kernelImageBinaries(img kernelImage, inv inventory.Inventory) []string {
	seen := make(map[string]bool)
	var out []string
	for _, p := range inv.Packages {
		if p.SourcePackage != img.source || p.SourceVersion != img.version || !isKernelImageBinary(p.BinaryPackage) {
			continue
		}
		name, _, _ := strings.Cut(p.BinaryPackage, ":")
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

// hasInstalledKernelImageABI reports whether a bootable kernel image of the
// given kernel variant and ABI is installed. It matches the image across
// signed/unsigned/meta source aliases (so a "linux-signed" image backs a
// "linux" advisory of the same variant and ABI) rather than by an exact
// source-package name, and compares the image's own source-version ABI.
func hasInstalledKernelImageABI(inv inventory.Inventory, variant, abi string) bool {
	for _, p := range inv.Packages {
		if !isKernelImageBinary(p.BinaryPackage) {
			continue
		}
		if !isKernelFamilySource(p.SourcePackage) || kernelVariant(p.SourcePackage) != variant {
			continue
		}
		if pabi, ok := kernelABI(p.SourceVersion); ok && pabi == abi {
			return true
		}
	}
	return false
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
		// A fix exists. Determine whether the kernel that boots next already
		// carries it (reboot pending) or not.
		return rebootRequiredForFix(f.fixTarget(), inv)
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

// bootImage is the installed kernel image a reboot would move to: the newest
// linux-image-* (signed or unsigned) of the running kernel's variant, upstream
// series, flavor and host architecture. Only such an image is evidence for the
// running kernel's fix: another series (an HWE kernel) or another variant's
// source is not.
type bootImage struct {
	abi, sourceVersion string
}

// newestBootImage picks that image from the inventory. ok is false when the
// running release, an eligible image, or the ordering between images cannot be
// established.
func newestBootImage(inv inventory.Inventory) (bootImage, bool) {
	runABI, runFlavor, ok := splitKernelRelease(inv.Kernel.Running)
	if !ok || inv.Kernel.ResolvedSourcePackage == "" {
		return bootImage{}, false
	}
	variant := kernelVariant(inv.Kernel.ResolvedSourcePackage)
	var best bootImage
	found := false
	for _, p := range inv.Packages {
		name, pkgArch, qualified := strings.Cut(p.BinaryPackage, ":")
		if qualified && (inv.Arch == "" || pkgArch != inv.Arch) {
			continue // another architecture's image cannot boot here
		}
		rel := strings.TrimPrefix(name, "linux-image-")
		if rel == name {
			continue
		}
		rel = strings.TrimPrefix(rel, "unsigned-")
		abi, flavor, ok := splitKernelRelease(rel)
		if !ok || flavor != runFlavor || kernelSeries(abi) != kernelSeries(runABI) || kernelVariant(p.SourcePackage) != variant {
			continue
		}
		img := bootImage{abi: abi, sourceVersion: p.SourceVersion}
		if !found {
			best, found = img, true
			continue
		}
		cmp, err := compareVersions(img.abi, best.abi)
		if err != nil {
			return bootImage{}, false
		}
		if cmp == 0 {
			if cmp, err = compareVersions(img.sourceVersion, best.sourceVersion); err != nil {
				return bootImage{}, false
			}
		}
		if cmp > 0 {
			best = img
		}
	}
	return best, found
}

// rebootRequiredForFix reports whether the image a reboot would move to
// (newestBootImage) satisfies every piece of fix evidence: its source version
// reaches the fixed version and its ABI reaches the kernel fix ABI, whichever
// are set. One concrete image must satisfy all of them. It is nil when the
// target is empty or unresolved, the image cannot be determined or compared,
// or the running kernel already meets the ABI (inconsistent with an exposed
// finding).
func rebootRequiredForFix(t fixTarget, inv inventory.Inventory) *bool {
	if t.unresolved || t.empty() {
		return nil
	}
	if t.kernelABI != "" {
		runABI, ok := kernelABI(inv.Kernel.Running)
		if !ok || kernelSeries(runABI) != kernelSeries(strings.TrimPrefix(t.kernelABI, "0:")) {
			return nil
		}
		if cmp, err := compareVersions(runABI, t.kernelABI); err != nil || cmp >= 0 {
			return nil
		}
	}
	img, ok := newestBootImage(inv)
	if !ok {
		return nil
	}
	meets := true
	if t.version != "" {
		cmp, err := compareVersions(img.sourceVersion, t.version)
		if err != nil {
			return nil
		}
		meets = meets && cmp >= 0
	}
	if t.kernelABI != "" {
		cmp, err := compareVersions(img.abi, t.kernelABI)
		if err != nil {
			return nil
		}
		meets = meets && cmp >= 0
	}
	return &meets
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
