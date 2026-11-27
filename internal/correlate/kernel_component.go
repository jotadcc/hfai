package correlate

import (
	"regexp"
	"sort"
	"strings"

	"github.com/jotadcc/hfai/internal/inventory"
)

// The running kernel is one logical component even though different feeds key
// their evidence under different source-package names: OSV attributes kernel
// CVEs to source "linux" (via the installed linux-headers-*/linux-tools-*/
// linux-libc-dev binaries), while OVAL attributes the same CVEs to the running
// kernel image's source (e.g. "linux-signed"). Keyed verbatim, each kernel CVE
// would be counted once per source name and installed-version string. The
// functions below recognize the running kernel's ABI across those names and
// collapse the component's findings to one per CVE before scoring ever sees
// them.

// kernelABIRe captures the upstream+ABI identifier shared by a running kernel
// uname ("6.8.0-147-generic") and an Ubuntu kernel source version
// ("6.8.0-147.147"): both begin with "6.8.0-147". The ABI number is the
// integer immediately after the upstream version and before the flavor
// ("-generic") or upload ("...147") suffix.
var kernelABIRe = regexp.MustCompile(`^(\d+(?:\.\d+)*-\d+)`)

// kernelABI extracts that upstream+ABI identifier. ok is false when the string
// does not carry a parseable ABI, so callers fail closed and do not merge.
func kernelABI(s string) (string, bool) {
	m := kernelABIRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return "", false
	}
	return m[1], true
}

// kernelSourcePrefixes are the non-"linux" source-package names (and name
// prefixes) that still package the kernel itself: the signed image, the
// version-tracking metapackage, HWE backport kernels and the hardware/cloud
// flavors. This list is deliberately narrow — "linux"-prefixed sources that
// are not the kernel (linux-base, linux-firmware, linux-atm, …) are not
// listed and never match, so they are never merged into the kernel component.
var kernelSourcePrefixes = []string{
	"linux-signed", "linux-meta", "linux-hwe",
	"linux-aws", "linux-azure", "linux-gcp", "linux-gke", "linux-oracle",
	"linux-kvm", "linux-lowlatency", "linux-raspi", "linux-riscv",
	"linux-ibm", "linux-nvidia", "linux-intel", "linux-starfive",
	"linux-xilinx", "linux-laptop", "linux-oem",
}

// IsKernelSourcePackage reports whether a source-package name packages the
// Linux kernel itself. It is the exported form of the engine's internal
// kernel-family predicate (isKernelFamilySource), exposed so callers outside
// the engine — e.g. the feeds package scoping the CVE Tracker cross-check —
// can exclude kernel sources without duplicating the family list.
//
// It matches bare "linux" and the signed/meta/HWE and hardware-flavour
// variants ("linux-signed", "linux-signed-*", "linux-meta", "linux-meta-*",
// "linux-hwe-*", "linux-aws", "linux-aws-*", ...). It deliberately does NOT
// match unrelated "linux-"-prefixed sources that do not package the kernel —
// notably "linux-firmware" (also linux-base, linux-atm, ...), which are never
// treated as kernel and so are never excluded on that basis.
func IsKernelSourcePackage(src string) bool { return isKernelFamilySource(src) }

// isKernelFamilySource reports whether a source-package name packages the
// kernel. Bare "linux" matches exactly; the role/flavor variants match on
// their prefix (so "linux-signed-hwe-6.8" and "linux-aws" match) but
// unrelated "linux-"-prefixed sources do not.
func isKernelFamilySource(src string) bool {
	if src == "linux" {
		return true
	}
	for _, p := range kernelSourcePrefixes {
		if src == p || strings.HasPrefix(src, p+"-") {
			return true
		}
	}
	return false
}

// inRunningKernelComponent reports whether a finding's (source package,
// installed version) belongs to the one running-kernel component. It matches
// the running kernel's own resolved source exactly, plus any kernel-family
// source whose installed version shares the running kernel's ABI. A
// kernel-family source installed at a different ABI (e.g. headers for an older
// or newer kernel left on the host) is deliberately not a match.
//
// Only the running kernel's own variant merges: its unsigned source, signed
// source and metapackage source (e.g. "linux", "linux-signed", "linux-meta",
// or "linux-hwe-6.8", "linux-signed-hwe-6.8", "linux-meta-hwe-6.8"). Another
// variant that happens to share the ABI (e.g. "linux-lowlatency" next to a
// running "linux-signed") stays its own finding.
func inRunningKernelComponent(src, ver, kernelSrc, kernelVer, runningABI string) bool {
	if src == kernelSrc && ver == kernelVer {
		return true
	}
	if !isKernelFamilySource(src) || kernelVariant(src) != kernelVariant(kernelSrc) {
		return false
	}
	abi, ok := kernelABI(ver)
	return ok && abi == runningABI
}

// kernelVariant strips the signed/meta packaging role from a kernel source
// name: "linux-signed-hwe-6.8" and "linux-meta-hwe-6.8" both map to
// "linux-hwe-6.8"; "linux-signed" maps to "linux".
func kernelVariant(src string) string {
	for _, role := range []string{"linux-signed", "linux-meta"} {
		if src == role {
			return "linux"
		}
		if strings.HasPrefix(src, role+"-") {
			return "linux-" + strings.TrimPrefix(src, role+"-")
		}
	}
	return src
}

// mergeRunningKernelComponent collapses every finding that belongs to the
// running-kernel component to one finding per CVE, keyed under the running
// kernel's resolved source package. It fails closed: if the running kernel's
// source or ABI cannot be determined, findings are returned untouched so no
// duplicate is silently dropped.
func mergeRunningKernelComponent(findings []Finding, inv inventory.Inventory, feeds FeedSet) []Finding {
	kernelSrc := inv.Kernel.ResolvedSourcePackage
	kernelVer := inv.Kernel.ResolvedSourceVersion
	runningABI, ok := kernelABI(inv.Kernel.Running)
	if !ok {
		runningABI, ok = kernelABI(kernelVer)
	}
	if !ok || kernelSrc == "" || kernelVer == "" {
		return findings
	}

	var out []Finding
	byCVE := map[string][]Finding{}
	var order []string
	for _, f := range findings {
		if !inRunningKernelComponent(f.SourcePackage, f.InstalledVersion, kernelSrc, kernelVer, runningABI) {
			out = append(out, f)
			continue
		}
		if _, seen := byCVE[f.CVE]; !seen {
			order = append(order, f.CVE)
		}
		byCVE[f.CVE] = append(byCVE[f.CVE], f)
	}
	for _, cve := range order {
		out = append(out, mergeKernelGroup(byCVE[cve], inv, feeds, kernelSrc, kernelVer, runningABI))
	}
	return out
}

// mergeKernelGroup merges the findings for one CVE within the running-kernel
// component into a single finding. The most conservative exposure wins (via
// conservativeRank), so a clean reading can never override a non-clean one and
// a merge can never turn a non-clean state into NOT_EXPOSED. The winner's
// Exposure, ExposureDetail and Remediation are kept exact; Source lists every
// contributing feed; the merged package names and any cross-source state
// conflict are recorded in Annotations.
func mergeKernelGroup(group []Finding, inv inventory.Inventory, feeds FeedSet, kernelSrc, kernelVer, runningABI string) Finding {
	// Sort for a deterministic winner on ties and deterministic annotations,
	// independent of the (map-derived) order findings were assembled in.
	sorted := append([]Finding(nil), group...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].SourcePackage != sorted[j].SourcePackage {
			return sorted[i].SourcePackage < sorted[j].SourcePackage
		}
		if sorted[i].Source != sorted[j].Source {
			return sorted[i].Source < sorted[j].Source
		}
		return sorted[i].InstalledVersion < sorted[j].InstalledVersion
	})

	best := sorted[0]
	conflict := false
	for _, f := range sorted[1:] {
		if f.Exposure != best.Exposure {
			conflict = true
		}
		// Strict greater-than keeps the first (lowest-sorted) finding on a tie,
		// so the winner — and thus the kept ExposureDetail — is deterministic.
		if conservativeRank(f.Exposure) > conservativeRank(best.Exposure) {
			best = f
		}
	}

	// Start from the conservative winner so Exposure, ExposureDetail,
	// FixedVersion and Remediation stay internally consistent, then re-badge
	// identity to the running kernel and union the CVE-global enrichment.
	merged := best
	merged.SourcePackage = kernelSrc
	merged.InstalledVersion = kernelVer
	merged.Source = joinFindingSources(sorted)
	if merged.Priority == "" {
		merged.Priority = firstFindingPriority(sorted)
	}
	if merged.DisclosureDate == nil {
		merged.DisclosureDate = firstFindingDisclosure(sorted)
	}
	if merged.CVSSBaseScore == nil {
		merged.CVSSBaseScore = firstFindingCVSS(sorted)
	}
	if merged.KnownExploited == nil {
		merged.KnownExploited = firstFindingKEV(sorted)
	}
	// Fix evidence is taken only from findings that reached the winning state,
	// so it never contradicts the kept exposure: OSV typically supplies the
	// source fixed version and OVAL the kernel ABI for the same reading.
	var fvs, abis []string
	unverifiable := false
	for _, f := range sorted {
		// A reading in any state whose fix could not be verified voids
		// verification for the merged finding.
		unverifiable = unverifiable || f.fixUnverifiable
		if f.Exposure != merged.Exposure {
			continue
		}
		fvs = append(fvs, f.FixedVersion)
		abis = append(abis, f.FixedKernelABI)
	}
	fv, okV := highestVersionOK(fvs)
	abi, okA := highestVersionOK(abis)
	unverifiable = unverifiable || !okV || !okA
	if unverifiable {
		abi = ""
	}
	if fv != best.FixedVersion || abi != best.FixedKernelABI || unverifiable != best.fixUnverifiable {
		merged.FixedVersion, merged.FixedKernelABI, merged.fixUnverifiable = fv, abi, unverifiable
		switch {
		case unverifiable && best.FixedKernelABI != "":
			merged.ExposureDetail = detailKernelFixUnverified
		case abi != "" && merged.ExposureDetail == "running kernel ABI is below "+best.FixedKernelABI:
			merged.ExposureDetail = "running kernel ABI is below " + abi
		}
		// Recompute remediation against the completed fix evidence. A Pro/ESM
		// gate from a same-state reading is kept only if its fixed version
		// still reaches the merged kernel fix ABI.
		target := merged.fixTarget()
		if sameStatePro(sorted, merged.Exposure, target) && !standardPublication(target, feeds.Remediation[kernelSrc]) {
			merged.Remediation = Remediation{Status: RemediationRequiresPro, Detail: target.withKernelABI("fix is gated behind Ubuntu Pro/ESM per OSV ecosystem")}
		} else {
			merged.Remediation = remediationFor(merged.Exposure, target, nil, feeds.Remediation[kernelSrc])
		}
	} else if best.Remediation.Status != RemediationRequiresPro && sameStatePro(sorted, merged.Exposure, merged.fixTarget()) && !standardPublication(merged.fixTarget(), feeds.Remediation[kernelSrc]) {
		merged.Remediation = Remediation{Status: RemediationRequiresPro, Detail: merged.fixTarget().withKernelABI("fix is gated behind Ubuntu Pro/ESM per OSV ecosystem")}
	}

	// Whatever path set it, a Pro-only gate is contradicted by the running
	// kernel's own standard-pocket publication of the fix.
	if merged.Remediation.Status == RemediationRequiresPro && standardPublication(merged.fixTarget(), feeds.Remediation[kernelSrc]) {
		merged.Remediation = remediationFor(merged.Exposure, merged.fixTarget(), nil, feeds.Remediation[kernelSrc])
	}

	// Rebuild annotations: carry the non-derived notes (dropping livepatch
	// lines, which annotateRunningKernel re-adds below), then record the
	// component merge and any cross-source state conflict.
	merged.Annotations = carryKernelAnnotations(sorted)
	if needsMergeNote(sorted, kernelSrc, kernelVer) {
		merged.Annotations = append(merged.Annotations, kernelMergeAnnotation(sorted, runningABI))
	}
	if conflict {
		merged.Annotations = append(merged.Annotations, kernelConflictAnnotation(sorted))
	}

	// The merged finding is the running kernel; recompute reboot-required and
	// livepatch context against its final exposure and fixed version.
	annotateRunningKernel(&merged, inv, feeds)
	return merged
}

// sameStatePro reports whether a finding with the given exposure was found to
// need Ubuntu Pro/ESM for a fix that still satisfies the merged target: not
// when the target is unverifiable, and only if that finding's own fixed
// version reaches the merged fixed version and kernel fix ABI.
func sameStatePro(group []Finding, state ExposureState, target fixTarget) bool {
	if target.unresolved || target.empty() {
		return false
	}
	for _, f := range group {
		if f.Exposure != state || f.Remediation.Status != RemediationRequiresPro {
			continue
		}
		if target.meetsFix(f.FixedVersion) {
			return true
		}
	}
	return false
}

// needsMergeNote reports whether the component actually rewrote identity or
// combined more than one finding, so a lone finding already keyed under the
// running kernel's source is not annotated with a no-op merge note.
func needsMergeNote(group []Finding, kernelSrc, kernelVer string) bool {
	if len(group) > 1 {
		return true
	}
	f := group[0]
	return f.SourcePackage != kernelSrc || f.InstalledVersion != kernelVer
}

func joinFindingSources(group []Finding) string {
	seen := map[string]bool{}
	var srcs []string
	for _, f := range group {
		for _, s := range strings.Split(f.Source, "+") {
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			srcs = append(srcs, s)
		}
	}
	sort.Strings(srcs)
	return strings.Join(srcs, "+")
}

func firstFindingPriority(group []Finding) string {
	for _, f := range group {
		if f.Priority != "" {
			return f.Priority
		}
	}
	return ""
}

func firstFindingDisclosure(group []Finding) *string {
	for _, f := range group {
		if f.DisclosureDate != nil {
			d := *f.DisclosureDate
			return &d
		}
	}
	return nil
}

func firstFindingCVSS(group []Finding) *float64 {
	for _, f := range group {
		if f.CVSSBaseScore != nil {
			s := *f.CVSSBaseScore
			return &s
		}
	}
	return nil
}

func firstFindingKEV(group []Finding) *bool {
	for _, f := range group {
		if f.KnownExploited != nil {
			b := *f.KnownExploited
			return &b
		}
	}
	return nil
}

// carryKernelAnnotations collects the group's annotations in order, dropping
// the derived livepatch lines (re-added by annotateRunningKernel) and
// de-duplicating the rest.
func carryKernelAnnotations(group []Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range group {
		for _, a := range f.Annotations {
			if isLivepatchAnnotation(a) || seen[a] {
				continue
			}
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

func isLivepatchAnnotation(a string) bool {
	return a == livepatchDetail(nil) || a == livepatchDetail(ptrBool(true)) || a == livepatchDetail(ptrBool(false))
}

func ptrBool(b bool) *bool { return &b }

func kernelMergeAnnotation(group []Finding, runningABI string) string {
	seen := map[string]bool{}
	var parts []string
	for _, f := range group {
		src := f.Source
		if src == "" {
			src = "unknown"
		}
		p := f.SourcePackage + " [" + src + "]"
		if seen[p] {
			continue
		}
		seen[p] = true
		parts = append(parts, p)
	}
	sort.Strings(parts)
	return "running-kernel component (ABI " + runningABI + "): merged findings from " + strings.Join(parts, ", ")
}

func kernelConflictAnnotation(group []Finding) string {
	seen := map[string]bool{}
	var parts []string
	for _, f := range group {
		src := f.Source
		if src == "" {
			src = "unknown"
		}
		p := f.SourcePackage + "[" + src + "]=" + string(f.Exposure)
		if seen[p] {
			continue
		}
		seen[p] = true
		parts = append(parts, p)
	}
	sort.Strings(parts)
	return "cross-source state conflict, kept most conservative (" + strings.Join(parts, ", ") + ")"
}
