package correlate

import (
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"

	"fmt"
	"sort"
	"strings"
)

// Correlate turns an inventory.Inventory and a normalized FeedSet into a Result. It
// never collapses an uncertain or still-vulnerable state into "clean":
// unparsable versions and unrecognized statuses fail closed to UNKNOWN, a
// primary feed outage is recorded as a CoverageGap and leaves
// Result.Assessable false so a caller cannot read it as clean.
//
// Exposure and remediation are kept strictly separate: Remediation is always
// computed as its own field from Launchpad/host-repository evidence and OSV
// ESM signals, never inferred from the exposure state alone.
func Correlate(inv inventory.Inventory, feeds FeedSet) Result {
	res := Result{Freshness: feeds.Freshness, EndOfLife: feeds.EndOfLife, Notices: feeds.Notices}
	if feeds.OVALModel != nil {
		merged := make(map[string][]Advisory, len(feeds.Advisories))
		for k, v := range feeds.Advisories {
			merged[k] = append([]Advisory(nil), v...)
		}
		ovalAdvisories, gaps := feeds.OVALModel.advisories(inv)
		res.Coverage = append(res.Coverage, gaps...)
		for k, v := range ovalAdvisories {
			merged[k] = append(merged[k], v...)
		}
		feeds.Advisories = merged
	}

	// Primary-feed coverage gaps. A primary feed that is unavailable with no
	// usable cache means some package's exposure was never learned, so it is
	// recorded explicitly rather than silently scoring the covered subset.
	//
	// The rule is one line, generalized over the family's primaries (design
	// §3): every listed primary must be available and there must be no blocking
	// gap. A provider that fills FeedSet.Primary (e.g. Debian) uses that list;
	// otherwise the legacy OSV/OVAL pair is used, so Ubuntu is identical.
	allPrimaryAvailable := true
	if len(feeds.Primary) > 0 {
		for _, p := range feeds.Primary {
			res.PrimarySources = append(res.PrimarySources, p.Name)
			if !p.Status.Available {
				res.Coverage = append(res.Coverage, CoverageGap{Source: p.Name, Reason: reasonOr(p.Status.Reason, "unavailable, no usable cache")})
				allPrimaryAvailable = false
			}
		}
	} else {
		res.PrimarySources = []string{"osv", "oval"}
		if !feeds.OSV.Available {
			res.Coverage = append(res.Coverage, CoverageGap{Source: "osv", Reason: reasonOr(feeds.OSV.Reason, "unavailable, no usable cache")})
			allPrimaryAvailable = false
		}
		if !feeds.OVAL.Available {
			res.Coverage = append(res.Coverage, CoverageGap{Source: "oval", Reason: reasonOr(feeds.OVAL.Reason, "unavailable, no usable cache")})
			allPrimaryAvailable = false
		}
	}
	// Advisory-only gaps (e.g. a failed CVE Tracker cross-check) are surfaced
	// but never block: only a blocking gap leaves the scan unassessable.
	res.Coverage = append(res.Coverage, feeds.Coverage...)
	res.Assessable = allPrimaryAvailable && !HasBlockingGap(res.Coverage)
	for _, p := range inv.Packages {
		if p.SourcePackage == "" || p.SourceVersion == "" {
			res.Coverage = append(res.Coverage, CoverageGap{Source: "inventory", Reason: "unresolved source for " + p.BinaryPackage})
			res.Assessable = false
		}
	}

	// Debian's running-kernel logic is handled separately and fail-closed
	// (debianKernelFindings): the Ubuntu ABI/OVAL machinery below assumes
	// Canonical's kernel packaging, and §7 requires boot-time provenance HFAI
	// cannot establish from the inventory, so a Debian kernel is a single
	// UNKNOWN finding rather than scored against a name/version match.
	debian := inv.Release.ID == "debian"

	kernelSrc := inv.Kernel.ResolvedSourcePackage
	kernelVer := inv.Kernel.ResolvedSourceVersion
	// The running kernel is treated as positively resolved only when its source
	// package/version are known AND inv.Kernel.RunningBinaryPackage names an
	// installed kernel image binary at that source version
	// (runningKernelImageInstalled). dpkg.ResolveKernel sets all three from the
	// same installed linux-image package, so a consistent inventory always
	// satisfies this; an inconsistent one (running binary unset, or naming a
	// package that is not an installed image at the resolved source version)
	// fails closed below — the running kernel gets its single UNKNOWN finding
	// (kernelFindings) and every installed image is listed informationally,
	// exactly as when the source itself is unresolved. This keeps the running
	// binary's identity a hard requirement, so a sibling flavor at the same
	// source version can never be silently scored as the running image.
	runningABI, abiOK := runningKernelABI(inv)
	kernelKnown := abiOK && runningKernelImageInstalled(inv)

	// The running kernel's variant and ABI, used to tell its own installed
	// image (handled by the running-kernel component) apart from any other
	// installed image (handled by the image-driven pass below).
	runningVariant := kernelVariant(kernelSrc)

	// The running kernel's own binary package (":arch" stripped to match the
	// names kernelImageBinaries returns). Only this binary is the running image;
	// every other installed image binary — including a sibling flavor built from
	// the same source version (e.g. linux-image-...-generic next to a running
	// linux-image-...-generic-64k) — is listed informationally, not scored.
	// kernelKnown already requires this binary to be set and to name an installed
	// image at the resolved (source, version), so whenever a running-kernel group
	// is formed below runningBinary is non-empty and identifies the running
	// image.
	runningBinary, _, _ := strings.Cut(inv.Kernel.RunningBinaryPackage, ":")

	// Candidates for the running kernel's own (source, version) are kept raw
	// and merged once with the OVAL kernel candidates, so no feed evidence
	// (fixed version, ABI, Pro/ESM ecosystem) is lost to an intermediate
	// Finding.
	kernelCands := map[string][]candidate{}
	var kernelOrder []string
	addKernel := func(cve string, cs []candidate) {
		if _, ok := kernelCands[cve]; !ok {
			kernelOrder = append(kernelOrder, cve)
		}
		kernelCands[cve] = append(kernelCands[cve], cs...)
	}

	for _, sv := range distinctSourceVersions(inv.Packages) {
		advisories := append([]Advisory(nil), feeds.Advisories[sv.pkg]...)
		// The running kernel's own (source, version) group is routed into the
		// running-kernel component below. Within it, only the running image
		// binary's advisories may be scored: a sibling image flavor built from the
		// same source version (e.g. linux-image-...-generic next to the running
		// ...-generic-64k) is a different, non-running image, so an advisory keyed
		// to that sibling binary must not become a running-kernel finding — it is
		// listed informationally only (docs/scoring.md §Running kernel is the only
		// scored kernel image). Non-image companions (headers/tools/modules) and
		// the running binary itself keep today's behaviour. A running-kernel group
		// forms only when kernelKnown, which already requires runningBinary to be
		// set and to name an installed image at this source version, so the
		// sibling filter below never has to guard against an unresolved binary.
		runningKernelGroup := kernelKnown && sv.pkg == kernelSrc && sv.ver == kernelVer
		for _, p := range inv.Packages {
			if p.SourcePackage != sv.pkg || p.SourceVersion != sv.ver {
				continue
			}
			if runningKernelGroup && isKernelImageBinary(p.BinaryPackage) {
				if name, _, _ := strings.Cut(p.BinaryPackage, ":"); name != runningBinary {
					continue // sibling (non-running) image binary: never scored
				}
			}
			for _, a := range feeds.Advisories[p.BinaryPackage] {
				if a.BinaryPackage == p.BinaryPackage {
					a.SourcePackage = sv.pkg
					a.BinaryVersion = p.BinaryVersion
					advisories = append(advisories, a)
				}
			}
		}
		if len(advisories) == 0 {
			continue
		}

		if debian {
			// Debian kernel CVEs are handled by debianKernelFindings below,
			// fail-closed per §7. Skip kernel-family sources here so a stale
			// userspace leftover (linux-libc-dev, linux-headers-*) never produces
			// an ordinary exposure finding against a kernel source version.
			if isKernelFamilySource(sv.pkg) {
				continue
			}
			byCVE, order := candidatesForPackage(sv.pkg, sv.ver, advisories)
			for _, cve := range order {
				res.Findings = append(res.Findings, mergeCandidates(cve, sv.pkg, sv.ver, byCVE[cve], feeds))
			}
			continue
		}

		// Kernel CVEs attach to installed kernel image packages, never to
		// residual userspace packages (linux-libc-dev, linux-tools-*,
		// linux-headers-*) built from a kernel source. A kernel-family
		// (source, version) that is not the running kernel is decided purely on
		// whether a bootable image of that variant and ABI is installed,
		// matched across signed/unsigned/meta source aliases. This runs whether
		// or not the running kernel could be resolved, so an image-less
		// userspace leftover never produces an ordinary exposure finding:
		//
		//   - An installed image of this variant and ABI exists. Kernel CVEs
		//     attach to that image; this (possibly userspace) package is skipped
		//     here. If that image is the running kernel its CVEs are assessed on
		//     the running-kernel path below; if it is another installed image it
		//     is not scored at all, only listed informationally by the
		//     image-driven pass (maintainer decision F7). Either way the
		//     userspace leftover cannot mask the image or report a wrong version.
		//   - No such image, same variant as the running kernel: a superseded
		//     leftover whose CVEs still apply to the running kernel; route them
		//     into the running-kernel component, assessed against the running
		//     image (which may already carry the fix).
		//   - No such image, another variant (running kernel resolved): a
		//     userspace leftover of a kernel the host does not run; never kernel
		//     exposure, at any ABI.
		//   - No parseable ABI, or the running kernel is unresolved so no image
		//     association can be established: fail closed to UNKNOWN rather than
		//     drop it or trust a stale userspace version.
		if isKernelFamilySource(sv.pkg) && !(kernelKnown && sv.pkg == kernelSrc && sv.ver == kernelVer) {
			abi, abiOK := kernelABI(sv.ver)
			variant := kernelVariant(sv.pkg)
			switch {
			case !abiOK:
				byCVE, order := candidatesForPackage(sv.pkg, sv.ver, advisories)
				for _, cve := range order {
					res.Findings = append(res.Findings, unresolvedKernelFinding(cve, sv.pkg, sv.ver, byCVE[cve], feeds))
				}
				continue
			case hasInstalledKernelImageABI(inv, variant, abi):
				// An installed image backs this ABI, so this (possibly userspace)
				// package is skipped here. The running kernel's own leftover has
				// its alias-keyed advisories fed into the running-kernel component
				// below, assessed at the running image's version; any other image
				// is handled (informational only) by the image-driven pass. Either
				// way a fixed userspace version at the same ABI cannot mask it.
				continue
			case kernelKnown && variant == runningVariant:
				byCVE, order := candidatesForPackage(sv.pkg, kernelVer, advisories)
				for _, cve := range order {
					addKernel(cve, byCVE[cve])
				}
				continue
			case kernelKnown:
				continue
			default:
				byCVE, order := candidatesForPackage(sv.pkg, sv.ver, advisories)
				for _, cve := range order {
					res.Findings = append(res.Findings, unresolvedKernelFinding(cve, sv.pkg, sv.ver, byCVE[cve], feeds))
				}
				continue
			}
		}

		byCVE, order := candidatesForPackage(sv.pkg, sv.ver, advisories)
		if kernelKnown && sv.pkg == kernelSrc && sv.ver == kernelVer {
			for _, cve := range order {
				addKernel(cve, byCVE[cve])
			}
			continue
		}
		for _, cve := range order {
			res.Findings = append(res.Findings, mergeCandidates(cve, sv.pkg, sv.ver, byCVE[cve], feeds))
		}
	}

	if debian {
		// Debian running kernel: fail-closed to a single UNKNOWN finding (§7),
		// every installed image listed informationally only.
		df, imgs := debianKernelFindings(inv)
		res.Findings = append(res.Findings, df...)
		res.NonRunningKernelImages = append(res.NonRunningKernelImages, imgs...)
		sort.SliceStable(res.Findings, func(i, j int) bool {
			a, b := res.Findings[i], res.Findings[j]
			if a.CVE != b.CVE {
				return a.CVE < b.CVE
			}
			if a.SourcePackage != b.SourcePackage {
				return a.SourcePackage < b.SourcePackage
			}
			return a.InstalledVersion < b.InstalledVersion
		})
		return res
	}

	// Installed kernel images. Only the running kernel image is scored
	// (maintainer decision F7, docs/scoring.md §Running kernel is the only
	// scored kernel image): a kernel CVE is real only against a bootable image,
	// and the advisory can be keyed under any of the variant's source aliases
	// (linux, linux-signed, linux-meta and the hwe/flavor equivalents), so the
	// running image's alias-keyed advisories are fed into the running-kernel
	// component here when they were not already walked in the package loop (e.g.
	// when the only installed package is the signed running image).
	//
	// Every installed image binary other than the running binary is recorded as
	// informational only — no exposure finding, no score weight — so neither a
	// non-running fallback kernel at another version nor a sibling flavor built
	// from the running image's own source version inflates the score or
	// duplicates the running image's rows. The running image is identified by
	// its binary package (inv.Kernel.RunningBinaryPackage), not by its (source,
	// version) alone, because a sibling flavor shares that source version. When
	// the running kernel is unresolved (kernelKnown is false) no image is
	// identified as running, so all images are listed informationally while the
	// running kernel's own risk stays visible as a separate UNKNOWN finding
	// (kernelFindings); the fail-closed reading is never dropped.
	for _, img := range distinctInstalledKernelImages(inv) {
		if kernelKnown && img.variant == runningVariant && img.abi == runningABI {
			// One source version can build several bootable flavors. Only the
			// running binary is the running image (scored on the running-kernel
			// path); any sibling flavor at this same source version is another
			// installed image, so it is listed informationally — never scored, no
			// finding, never a duplicate. kernelKnown guarantees runningBinary is
			// set and names the running image here, so it is skipped and only the
			// siblings are listed.
			for _, bin := range kernelImageBinaries(img, inv) {
				if bin == runningBinary {
					continue
				}
				res.NonRunningKernelImages = append(res.NonRunningKernelImages, NonRunningKernelImage{
					BinaryPackage: bin,
					SourcePackage: img.source,
					SourceVersion: img.version,
				})
			}
			advisories := advisoriesForKernelImage(img, inv, feeds)
			if len(advisories) == 0 {
				continue
			}
			// The running image itself is already walked in the package loop.
			// Other aliases (e.g. linux-hwe-* when only linux-signed-hwe-* is
			// installed, or when that alias exists only as skipped userspace)
			// still need to reach the running-kernel component, assessed at
			// the running image's version.
			var extra []Advisory
			for _, alias := range kernelSourceAliases(img.variant) {
				if alias == img.source {
					continue
				}
				for _, a := range feeds.Advisories[alias] {
					a.SourcePackage = img.source
					extra = append(extra, a)
				}
			}
			if len(extra) == 0 {
				continue
			}
			byCVE, order := candidatesForPackage(img.source, img.version, extra)
			for _, cve := range order {
				addKernel(cve, byCVE[cve])
			}
			continue
		}
		// Non-running installed kernel image: informational only, never scored.
		for _, bin := range kernelImageBinaries(img, inv) {
			res.NonRunningKernelImages = append(res.NonRunningKernelImages, NonRunningKernelImage{
				BinaryPackage: bin,
				SourcePackage: img.source,
				SourceVersion: img.version,
			})
		}
	}

	if feeds.OVALModel != nil {
		kc := feeds.OVALModel.kernelCandidates(inv)
		cves := make([]string, 0, len(kc))
		for cve := range kc {
			cves = append(cves, cve)
		}
		sort.Strings(cves)
		for _, cve := range cves {
			addKernel(cve, kc[cve])
		}
	}
	for _, cve := range kernelOrder {
		f := mergeCandidates(cve, kernelSrc, kernelVer, kernelCands[cve], feeds)
		annotateRunningKernel(&f, inv, feeds)
		res.Findings = append(res.Findings, f)
	}
	res.Findings = append(res.Findings, kernelFindings(inv, feeds)...)

	// Collapse the running-kernel component: OSV and OVAL attribute the same
	// kernel CVEs under different source names ("linux" vs "linux-signed"), so
	// without this they would be counted once per name/version.
	res.Findings = mergeRunningKernelComponent(res.Findings, inv, feeds)

	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if a.CVE != b.CVE {
			return a.CVE < b.CVE
		}
		if a.SourcePackage != b.SourcePackage {
			return a.SourcePackage < b.SourcePackage
		}
		return a.InstalledVersion < b.InstalledVersion
	})
	return res
}

func reasonOr(reason, fallback string) string {
	if strings.TrimSpace(reason) != "" {
		return reason
	}
	return fallback
}

type sourceVersion struct{ pkg, ver string }

// distinctSourceVersions preserves every distinct installed (source package,
// source version) pair in first-seen order — a host can legitimately carry
// several versions of one source package (e.g. multiple kernel ABIs), and
// each is evaluated separately.
func distinctSourceVersions(pkgs []dpkg.ResolvedPackage) []sourceVersion {
	seen := make(map[sourceVersion]bool)
	var out []sourceVersion
	for _, p := range pkgs {
		if p.SourcePackage == "" || p.SourceVersion == "" {
			continue
		}
		key := sourceVersion{pkg: p.SourcePackage, ver: p.SourceVersion}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	return out
}

// candidatesForPackage classifies every advisory for one installed (source
// package, version) pair and groups the readings per CVE, in first-seen
// order, for mergeCandidates to dedupe across sources.
func candidatesForPackage(pkg, installed string, advisories []Advisory) (map[string][]candidate, []string) {
	byCVE := make(map[string][]candidate)
	var order []string
	for _, adv := range advisories {
		if adv.SourcePackage != "" && adv.SourcePackage != pkg {
			continue
		}
		version := installed
		if adv.BinaryPackage != "" {
			if adv.BinaryVersion == "" {
				continue
			}
			version = adv.BinaryVersion
		}
		cls := classify(adv.Status, adv.FixedVersion, version)
		// Any advisory carrying OSV ranges is evaluated with the full range
		// evaluation, not its Status shortcut — Canonical OSV ("osv") and Debian
		// OSV ("debian-osv") alike (design §5.4). Ubuntu OVAL/tracker readings
		// carry no Ranges, so their classification is unchanged.
		if adv.Ranges != nil {
			cls = classifyOSVRanges(adv.Ranges, version)
		}
		if _, ok := byCVE[adv.CVE]; !ok {
			order = append(order, adv.CVE)
		}
		byCVE[adv.CVE] = append(byCVE[adv.CVE], candidate{adv: adv, cls: cls})
	}
	return byCVE, order
}

type candidate struct {
	adv Advisory
	cls classification
}

// conservativeRank orders exposure states from least conservative (0) to
// most conservative. On a cross-source conflict the highest rank wins, so a
// clean NOT_EXPOSED can never override a non-clean reading, and a concrete
// exposed state outranks UNKNOWN.
//
// IgnoredNoFix outranks VulnerableNoFix by policy (maintainer decision,
// docs/handoff.md §F4): when the CVE Tracker cross-check is enabled and it
// reports `ignored` for a package/CVE that OSV/OVAL only report as `needed`,
// the tracker's `ignored` wins so the finding is IGNORED_NO_FIX (still
// AFFECTED, scored at the ×0.25 no-fix weight, KEV floor still applies).
// IgnoredNoFix is only ever produced from a cve-tracker advisory, so when the
// cross-check is off there is no IgnoredNoFix candidate and a bare OSV/OVAL
// `needed` still resolves to VULNERABLE_NO_FIX exactly as before. `ignored` is
// never treated as NOT_EXPOSED.
func conservativeRank(s ExposureState) int {
	switch s {
	case NotExposed:
		return 0
	case Unknown:
		return 1
	case VulnerableFixAvailable:
		return 2
	case Pending:
		return 3
	case VulnerableDeferred:
		return 4
	case VulnerableNoFix:
		return 5
	case IgnoredNoFix:
		return 6
	default:
		return 1
	}
}

// mergeCandidates dedupes the candidate findings for one (CVE, source
// package, installed version) across OSV/OVAL/tracker. The most conservative
// state wins; any disagreement is recorded in ExposureDetail.
func mergeCandidates(cve, pkg, installed string, cands []candidate, feeds FeedSet) Finding {
	best := cands[0]
	conflict := false
	for _, c := range cands[1:] {
		if c.cls.state != best.cls.state {
			conflict = true
		}
		if conservativeRank(c.cls.state) > conservativeRank(best.cls.state) {
			best = c
		}
	}

	f := Finding{
		CVE:              cve,
		SourcePackage:    pkg,
		InstalledVersion: installed,
		FixedVersion:     pickFixedVersion(best, cands),
		FixedKernelABI:   pickFixedKernelABI(best, cands),
		Exposure:         best.cls.state,
		ExposureDetail:   kernelABIDetail(best, cands),
		Priority:         pickPriority(cands),
		Source:           joinSources(cands),
		DisclosureDate:   pickDisclosure(cands),
		Informational:    conservativeInformational(cands),

		fixUnverifiable: anyKernelFixUnresolved(cands) || !fixedComparable(best, cands),
	}

	// Provider annotations (e.g. Debian DSA/DLA ids, "release-level verdict
	// (Debian tracker)", "debian: package out of security support") are merged
	// first, then the cross-source conflict note. Ubuntu OSV/OVAL readings carry
	// none, so an Ubuntu finding's annotations are unchanged.
	f.Annotations = append(f.Annotations, mergedAnnotations(cands)...)
	if conflict {
		f.Annotations = append(f.Annotations, conflictDetail("", cands))
	}

	// Enrichment that is authoritative regardless of the originating feed.
	if feeds.NVD != nil {
		if score, ok := feeds.NVD[cve]; ok {
			s := score
			f.CVSSBaseScore = &s
		}
	}
	if f.CVSSBaseScore == nil {
		f.CVSSBaseScore = pickCVSS(cands)
	}
	if feeds.KEV != nil {
		v := feeds.KEV[cve] // present => true, absent => false (checked, not exploited)
		f.KnownExploited = &v
	}

	f.Remediation = remediationFor(f.Exposure, f.fixTarget(), cands, feeds.Remediation[pkg])
	// Debian end-of-life (bullseye past its security-support window, §5.5/§6):
	// an exposed Debian finding with no fix path has no verified remediation and,
	// with Freexian ELTS deliberately not used (maintainer decision 2026-11-29),
	// never will through standard channels — so it is NO_VERIFIED_PATH rather
	// than the generic UNKNOWN. Scoped to Debian readings on an end-of-life
	// release, so Ubuntu (including 25.10 EOL, whose Launchpad remediation is
	// wired) is unaffected.
	if feeds.EndOfLife && anyDebianReading(cands) && openNoFixState(f.Exposure) && f.Remediation.Status == RemediationUnknown {
		f.Remediation = Remediation{Status: RemediationNoVerifiedPath, Detail: "release is end of life; no verified fix path (ELTS not used)"}
	}
	// Debian tracker publication evidence (design §5.5): the repositories map
	// proves only that Debian published a fix, never that the host can install
	// it, so host apt evidence (unwired) is still required for AVAILABLE_APT.
	// Surface it as the detail of the UNKNOWN remediation an exposed Debian
	// finding carries, without changing the status. It never overrides a
	// NO_VERIFIED_PATH (e.g. bullseye end of life) or a non-UNKNOWN status.
	if f.Exposure != NotExposed && f.Remediation.Status == RemediationUnknown {
		if note := debianPublicationNote(cands); note != "" {
			f.Remediation.Detail = note
		}
	}
	return f
}

// anyDebianReading reports whether any candidate came from a Debian primary
// (debian-osv / debian-tracker), used to scope Debian-only remediation rules so
// Ubuntu findings are never affected.
func anyDebianReading(cands []candidate) bool {
	for _, c := range cands {
		if strings.HasPrefix(c.adv.Source, "debian") {
			return true
		}
	}
	return false
}

// openNoFixState reports the exposed states with no fix available (the Debian
// "open" CVEs of §5.5): still vulnerable, no released fix to move to.
func openNoFixState(s ExposureState) bool {
	switch s {
	case VulnerableNoFix, VulnerableDeferred, IgnoredNoFix, Pending:
		return true
	}
	return false
}

// debianPublicationNote returns the first Debian tracker publication note across
// the candidates (design §5.5). Only a tracker reading of a resolved row with a
// valid published fix carries one, so at most one candidate sets it.
func debianPublicationNote(cands []candidate) string {
	for _, c := range cands {
		if c.adv.PublicationNote != "" {
			return c.adv.PublicationNote
		}
	}
	return ""
}

// unresolvedKernelFinding fails closed to UNKNOWN for a kernel-family package
// whose ABI — and therefore its association to an installed kernel image —
// could not be determined. The CVE is neither silently dropped nor read as a
// concrete exposure against a stale userspace version; enrichment that does
// not depend on the exposure state is still carried.
func unresolvedKernelFinding(cve, pkg, installed string, cands []candidate, feeds FeedSet) Finding {
	f := Finding{
		CVE:              cve,
		SourcePackage:    pkg,
		InstalledVersion: installed,
		Exposure:         Unknown,
		ExposureDetail:   "kernel image/ABI association could not be resolved; exposure is unknown, not clean",
		Priority:         pickPriority(cands),
		Source:           joinSources(cands),
		DisclosureDate:   pickDisclosure(cands),
		Remediation:      Remediation{Status: RemediationUnknown, Detail: "kernel image/ABI unresolved; remediation not assessable"},
		fixUnverifiable:  true,
	}
	if feeds.NVD != nil {
		if score, ok := feeds.NVD[cve]; ok {
			s := score
			f.CVSSBaseScore = &s
		}
	}
	if f.CVSSBaseScore == nil {
		f.CVSSBaseScore = pickCVSS(cands)
	}
	if feeds.KEV != nil {
		v := feeds.KEV[cve]
		f.KnownExploited = &v
	}
	return f
}

// fixTarget is the fix evidence a reboot or a publication must satisfy.
func (f Finding) fixTarget() fixTarget {
	return fixTarget{version: f.FixedVersion, kernelABI: f.FixedKernelABI, unresolved: f.fixUnverifiable}
}

// anyKernelFixUnresolved reports whether any reading for the CVE, in any
// state, is a kernel reading whose fix availability could not be determined:
// the other readings' fix evidence might not clear it.
func anyKernelFixUnresolved(cands []candidate) bool {
	for _, c := range cands {
		if c.cls.kernelFixUnresolved {
			return true
		}
	}
	return false
}

// fixedComparable reports whether the winning state's fixed versions and
// kernel fix ABIs can each be ordered, so their highest is a real target.
func fixedComparable(best candidate, cands []candidate) bool {
	var vs, abis []string
	for _, c := range append([]candidate{best}, cands...) {
		if c.cls.state == best.cls.state {
			vs = append(vs, c.adv.FixedVersion)
			abis = append(abis, c.adv.FixedKernelABI)
		}
	}
	_, okV := highestVersionOK(vs)
	_, okA := highestVersionOK(abis)
	return okV && okA
}

// pickFixedVersion keeps the fixed version consistent with the winning state:
// it is taken only from readings in that state, never borrowed from a
// candidate with a different reading (e.g. a NOT_EXPOSED candidate whose fix
// the running version already meets). When several readings carry one, every
// one of them must be satisfied, so the highest wins, independent of order;
// incomparable versions fail closed to "" (nothing to verify against).
func pickFixedVersion(best candidate, cands []candidate) string {
	var vs []string
	for _, c := range append([]candidate{best}, cands...) {
		if c.cls.state == best.cls.state {
			vs = append(vs, c.adv.FixedVersion)
		}
	}
	return highestVersion(vs)
}

// highestVersion returns the highest non-empty version, independent of input
// order, or "" if there is none or any two cannot be compared (see
// highestVersionOK, which callers use to mark that as unverifiable).
func highestVersion(vs []string) string {
	v, _ := highestVersionOK(vs)
	return v
}

func highestVersionOK(vs []string) (string, bool) {
	out := ""
	for _, v := range vs {
		if v == "" || v == out {
			continue
		}
		if out == "" {
			out = v
			continue
		}
		cmp, err := compareVersions(v, out)
		if err != nil {
			return "", false
		}
		if cmp > 0 {
			out = v
		}
	}
	return out, true
}

// pickFixedKernelABI takes the kernel fix ABI from the candidates that share
// the winning state. When several OVAL definitions for one CVE each carry a
// threshold, every one of them must be cleared, so the highest wins; the
// result does not depend on candidate order. Incomparable thresholds fail
// closed to "" (no ABI claimed, reboot-required stays unknown).
//
// A kernel reading for the CVE whose fix availability could not be
// determined (any state) voids the result: the resolved ABIs do not prove
// that reading's fix.
func pickFixedKernelABI(best candidate, cands []candidate) string {
	if anyKernelFixUnresolved(cands) {
		return ""
	}
	abis := []string{best.adv.FixedKernelABI}
	for _, c := range cands {
		if c.cls.state == best.cls.state {
			abis = append(abis, c.adv.FixedKernelABI)
		}
	}
	return highestKernelABI(abis)
}

// kernelABIDetail keeps ExposureDetail consistent with the merged kernel fix
// ABI: when the winner is an OVAL ABI reading, the detail names the final ABI,
// or says it could not be verified against every definition for the CVE.
func kernelABIDetail(best candidate, cands []candidate) string {
	if best.adv.FixedKernelABI == "" {
		return best.cls.detail
	}
	if abi := pickFixedKernelABI(best, cands); abi != "" {
		return "running kernel ABI is below " + abi
	}
	return detailKernelFixUnverified
}

const detailKernelFixUnverified = "running kernel is below a fixed ABI that could not be verified against every definition for this CVE"

// highestKernelABI returns the highest non-empty ABI threshold (see
// highestVersion).
func highestKernelABI(abis []string) string { return highestVersion(abis) }

// pickPriority prefers a Canonical priority from the richer sources first
// (CVE Tracker, then OSV, then OVAL), falling back to any non-empty value.
func pickPriority(cands []candidate) string {
	for _, pref := range []string{"cve-tracker", "osv", "oval"} {
		for _, c := range cands {
			if c.adv.Source == pref && c.adv.Priority != "" {
				return c.adv.Priority
			}
		}
	}
	for _, c := range cands {
		if c.adv.Priority != "" {
			return c.adv.Priority
		}
	}
	return ""
}

// conservativeInformational reports whether a merged (CVE, source package)
// finding may be treated as a Debian "unimportant" informational reading.
// Design §5.3 requires this to be decided conservatively across sources: the
// zero-weight treatment is only safe when *every* reading for the pair agrees
// it is unimportant. A single reading that is not flagged unimportant — a
// tracker row or OSV range with a real urgency, or any other non-unimportant
// reading — outweighs an unimportant one, so the finding keeps normal weight
// and never has a higher-severity reading silently zeroed. With no
// informational reading at all (every Ubuntu finding, any Debian finding with a
// real urgency) it is false, so no such finding is ever discounted. The scorer
// applies the remaining §5.3 guards (known affected state, KEV checked).
func conservativeInformational(cands []candidate) bool {
	if len(cands) == 0 {
		return false
	}
	for _, c := range cands {
		if !c.adv.Informational {
			return false
		}
	}
	return true
}

// mergedAnnotations collects every provider annotation across the candidates,
// deduplicated and sorted so the result never depends on candidate order.
func mergedAnnotations(cands []candidate) []string {
	seen := make(map[string]bool)
	var out []string
	for _, c := range cands {
		for _, a := range c.adv.Annotations {
			if a == "" || seen[a] {
				continue
			}
			seen[a] = true
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

func pickDisclosure(cands []candidate) *string {
	for _, c := range cands {
		if c.adv.DisclosureDate != nil {
			d := *c.adv.DisclosureDate
			return &d
		}
	}
	return nil
}

func pickCVSS(cands []candidate) *float64 {
	for _, c := range cands {
		if c.adv.CVSSBaseScore != nil {
			s := *c.adv.CVSSBaseScore
			return &s
		}
	}
	return nil
}

func joinSources(cands []candidate) string {
	seen := make(map[string]bool)
	var srcs []string
	for _, c := range cands {
		if c.adv.Source == "" || seen[c.adv.Source] {
			continue
		}
		seen[c.adv.Source] = true
		srcs = append(srcs, c.adv.Source)
	}
	sort.Strings(srcs)
	return strings.Join(srcs, "+")
}

func conflictDetail(winningDetail string, cands []candidate) string {
	var parts []string
	for _, c := range cands {
		parts = append(parts, fmt.Sprintf("%s=%s", c.adv.Source, c.cls.state))
	}
	sort.Strings(parts)
	base := "cross-source conflict, kept most conservative"
	if winningDetail != "" {
		base = winningDetail + "; " + base
	}
	return base + " (" + strings.Join(parts, ", ") + ")"
}

// fixTarget is what a publication or an installed kernel must reach to count
// as the fix: a source package version and/or, for running-kernel findings,
// the kernel ABI threshold; both when both are set. unresolved means some
// reading carries a kernel fix whose ABI is unknown, so nothing can be
// verified against the target.
type fixTarget struct {
	version    string
	kernelABI  string
	unresolved bool
}

// empty reports that there is no fix at all to verify against.
func (t fixTarget) empty() bool { return t.version == "" && t.kernelABI == "" && !t.unresolved }

// meetsFix reports whether a published source version reaches the target. A
// kernel ABI target compares the publication's upstream+ABI prefix
// ("6.8.0-149.149" -> "6.8.0-149"). Unparsable input, or an unresolved
// target, never meets it.
func (t fixTarget) meetsFix(published string) bool {
	if t.unresolved || t.empty() {
		return false
	}
	if t.version != "" {
		cmp, err := compareVersions(published, t.version)
		if err != nil || cmp < 0 {
			return false
		}
	}
	if t.kernelABI != "" {
		abi, ok := kernelABI(published)
		if !ok || kernelSeries(abi) != kernelSeries(strings.TrimPrefix(t.kernelABI, "0:")) {
			return false // another kernel series is not this fix
		}
		cmp, err := compareVersions(abi, t.kernelABI)
		if err != nil || cmp < 0 {
			return false
		}
	}
	return true
}

// withKernelABI prefixes a remediation detail with the kernel fix ABI when the
// fix is known only as an ABI (or its ABI is unresolved), so the detail says
// what to move to.
func (t fixTarget) withKernelABI(detail string) string {
	if t.unresolved {
		return "kernel fix ABI could not be determined; " + detail
	}
	if t.version != "" || t.kernelABI == "" {
		return detail
	}
	return "kernel fix in ABI " + t.kernelABI + " or later; " + detail
}

// remediationFor computes the host-specific remediation status as a field
// separate from exposure. It never claims a fix is published or enabled
// without evidence, and it reports ESM/Pro-gated fixes as REQUIRES_PRO.
func remediationFor(state ExposureState, target fixTarget, cands []candidate, evidence RemediationEvidence) Remediation {
	if state == NotExposed {
		return Remediation{Status: RemediationUnknown, Detail: "not applicable: host is not exposed"}
	}

	if esmRequired(state, cands, target) && !standardFix(cands) && !standardPublication(target, evidence) {
		return Remediation{Status: RemediationRequiresPro, Detail: target.withKernelABI("fix is gated behind Ubuntu Pro/ESM per OSV ecosystem")}
	}

	if !evidence.Checked {
		return Remediation{Status: RemediationUnknown, Detail: target.withKernelABI("remediation evidence not available; not verified on this host")}
	}

	// With no released fix there is nothing to verify as published.
	if target.empty() {
		return Remediation{Status: RemediationNoVerifiedPath, Detail: "no fixed version published to verify against"}
	}

	var publishedNotEnabled bool
	for _, p := range evidence.Published {
		if p.Status != "Published" || !target.meetsFix(p.Version) {
			continue // not published, older than the fix, or unparsable
		}
		if pocketEnabledByDefault(p.Pocket) {
			return Remediation{Status: RemediationNoVerifiedPath, Detail: target.withKernelABI("publication found; host candidate not verified")}
		}
		publishedNotEnabled = true
	}
	if publishedNotEnabled {
		return Remediation{Status: RemediationPublishedNotEnabled, Detail: target.withKernelABI("fixed version published only in a pocket not enabled by default on this host")}
	}
	return Remediation{Status: RemediationNoVerifiedPath, Detail: target.withKernelABI("no published fixed version found for this host's enabled pockets")}
}

// esmRequired reports whether a candidate advisory in the winning state
// signals an Ubuntu Pro/ESM-only fix via the OSV ecosystem or availability
// note. A Pro channel only gates a fix that exists and suffices: there must be
// fix evidence to satisfy (a non-empty, verifiable target), and the candidate
// needs a valid fixed version that reaches it (fixed version and kernel fix
// ABI). A Pro reading in another state (e.g. one whose fix is already
// installed) says nothing about the winning reading's fix.
func esmRequired(state ExposureState, cands []candidate, target fixTarget) bool {
	if target.unresolved || target.empty() {
		return false
	}
	for _, c := range cands {
		if c.cls.state != state {
			continue
		}
		v := c.adv.FixedVersion
		if v == "" || validateDebianVersion(v) != nil || !target.meetsFix(v) {
			continue
		}
		if strings.Contains(c.adv.Ecosystem, "Pro") {
			return true
		}
		a := strings.ToLower(c.adv.Availability)
		if strings.Contains(a, "ubuntu pro") || strings.Contains(a, "esm") {
			return true
		}
	}
	return false
}

// standardPublication reports whether Launchpad evidence shows the fix
// published in a pocket enabled by default, which contradicts a Pro-only
// gate even before the host's own candidate is verified.
func standardPublication(target fixTarget, evidence RemediationEvidence) bool {
	if !evidence.Checked {
		return false
	}
	for _, p := range evidence.Published {
		if p.Status == "Published" && pocketEnabledByDefault(p.Pocket) && target.meetsFix(p.Version) {
			return true
		}
	}
	return false
}

// pocketEnabledByDefault treats the Release/Updates/Security pockets as
// enabled on a standard host and Proposed/Backports as not. A precise,
// host-specific apt-cache policy check belongs to the CLI layer; this is the
// conservative library default.
func pocketEnabledByDefault(pocket string) bool {
	switch pocket {
	case "Release", "Updates", "Security":
		return true
	default:
		return false
	}
}

func standardFix(cands []candidate) bool {
	for _, c := range cands {
		if c.adv.Source == "osv" && c.adv.FixedVersion != "" && !strings.Contains(c.adv.Ecosystem, "Pro") && !strings.Contains(strings.ToLower(c.adv.Availability), "esm") {
			return true
		}
	}
	return false
}
