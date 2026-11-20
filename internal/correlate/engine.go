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
	res := Result{Freshness: feeds.Freshness}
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
	if !feeds.OSV.Available {
		res.Coverage = append(res.Coverage, CoverageGap{Source: "osv", Reason: reasonOr(feeds.OSV.Reason, "unavailable, no usable cache")})
	}
	if !feeds.OVAL.Available {
		res.Coverage = append(res.Coverage, CoverageGap{Source: "oval", Reason: reasonOr(feeds.OVAL.Reason, "unavailable, no usable cache")})
	}
	// Both primary feeds are required for an assessable result.
	res.Coverage = append(res.Coverage, feeds.Coverage...)
	res.Assessable = feeds.OSV.Available && feeds.OVAL.Available && len(res.Coverage) == 0
	for _, p := range inv.Packages {
		if p.SourcePackage == "" || p.SourceVersion == "" {
			res.Coverage = append(res.Coverage, CoverageGap{Source: "inventory", Reason: "unresolved source for " + p.BinaryPackage})
			res.Assessable = false
		}
	}

	kernelSrc := inv.Kernel.ResolvedSourcePackage
	kernelVer := inv.Kernel.ResolvedSourceVersion
	kernelKnown := kernelSrc != "" && kernelVer != ""

	for _, sv := range distinctSourceVersions(inv.Packages) {
		advisories := append([]Advisory(nil), feeds.Advisories[sv.pkg]...)
		for _, p := range inv.Packages {
			if p.SourcePackage != sv.pkg || p.SourceVersion != sv.ver {
				continue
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
		isRunningKernel := kernelKnown && sv.pkg == kernelSrc && sv.ver == kernelVer
		for _, f := range findingsForPackage(sv.pkg, sv.ver, advisories, feeds) {
			if isRunningKernel {
				annotateRunningKernel(&f, inv, feeds)
			}
			res.Findings = append(res.Findings, f)
		}
	}

	if feeds.OVALModel != nil {
		for cve, candidates := range feeds.OVALModel.kernelCandidates(inv) {
			// Merge kernel evidence with any existing package finding conservatively.
			idx := -1
			for i := range res.Findings {
				f := res.Findings[i]
				if f.CVE == cve && f.SourcePackage == kernelSrc && f.InstalledVersion == kernelVer {
					idx = i
					break
				}
			}
			if idx >= 0 {
				f := res.Findings[idx]
				candidates = append(candidates, candidate{adv: Advisory{CVE: cve, Source: f.Source, FixedVersion: f.FixedVersion, FixedKernelABI: f.FixedKernelABI, Priority: f.Priority, CVSSBaseScore: f.CVSSBaseScore, DisclosureDate: f.DisclosureDate}, cls: classification{state: f.Exposure, detail: f.ExposureDetail}})
			}
			f := mergeCandidates(cve, kernelSrc, kernelVer, candidates, feeds)
			annotateRunningKernel(&f, inv, feeds)
			if idx >= 0 {
				res.Findings[idx] = f
			} else {
				res.Findings = append(res.Findings, f)
			}
		}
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

// findingsForPackage classifies every advisory for one installed
// (source package, version) pair, then dedupes across sources per CVE.
func findingsForPackage(pkg, installed string, advisories []Advisory, feeds FeedSet) []Finding {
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
		if adv.Source == "osv" && adv.Ranges != nil {
			cls = classifyOSVRanges(adv.Ranges, version)
		}
		c := candidate{adv: adv, cls: cls}
		if _, ok := byCVE[adv.CVE]; !ok {
			order = append(order, adv.CVE)
		}
		byCVE[adv.CVE] = append(byCVE[adv.CVE], c)
	}

	var out []Finding
	for _, cve := range order {
		out = append(out, mergeCandidates(cve, pkg, installed, byCVE[cve], feeds))
	}
	return out
}

type candidate struct {
	adv Advisory
	cls classification
}

// conservativeRank orders exposure states from least conservative (0) to
// most conservative. On a cross-source conflict the highest rank wins, so a
// clean NOT_EXPOSED can never override a non-clean reading, and a concrete
// exposed state outranks UNKNOWN.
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
	case IgnoredNoFix:
		return 5
	case VulnerableNoFix:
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
		ExposureDetail:   best.cls.detail,
		Priority:         pickPriority(cands),
		Source:           joinSources(cands),
		DisclosureDate:   pickDisclosure(cands),
	}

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

	f.Remediation = remediationFor(f.Exposure, fixTarget{version: f.FixedVersion, kernelABI: f.FixedKernelABI}, cands, feeds.Remediation[pkg])
	return f
}

// pickFixedVersion keeps the fixed version consistent with the winning state:
// the winner's own, else one from a candidate that reached the same state. It
// is never borrowed from a candidate with a different reading (e.g. a
// NOT_EXPOSED candidate whose fix the running version already meets), which
// would contradict the kept exposure and drive reboot/remediation off it.
func pickFixedVersion(best candidate, cands []candidate) string {
	if best.adv.FixedVersion != "" {
		return best.adv.FixedVersion
	}
	for _, c := range cands {
		if c.cls.state == best.cls.state && c.adv.FixedVersion != "" {
			return c.adv.FixedVersion
		}
	}
	return ""
}

// pickFixedKernelABI takes the kernel fix ABI from the candidates that share
// the winning state. When several OVAL definitions for one CVE each carry a
// threshold, every one of them must be cleared, so the highest wins; the
// result does not depend on candidate order. Incomparable thresholds fail
// closed to "" (no ABI claimed, reboot-required stays unknown).
func pickFixedKernelABI(best candidate, cands []candidate) string {
	abis := []string{best.adv.FixedKernelABI}
	for _, c := range cands {
		if c.cls.state == best.cls.state {
			abis = append(abis, c.adv.FixedKernelABI)
		}
	}
	return highestKernelABI(abis)
}

// highestKernelABI returns the highest non-empty ABI threshold, independent of
// input order, or "" if there is none or any two cannot be compared.
func highestKernelABI(abis []string) string {
	out := ""
	for _, abi := range abis {
		if abi == "" || abi == out {
			continue
		}
		if out == "" {
			out = abi
			continue
		}
		cmp, err := compareVersions(abi, out)
		if err != nil {
			return ""
		}
		if cmp > 0 {
			out = abi
		}
	}
	return out
}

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

// remediationFor computes the host-specific remediation status as a field
// separate from exposure. It never claims a fix is published or enabled
// without evidence, and it reports ESM/Pro-gated fixes as REQUIRES_PRO.
// fixTarget is what a publication must reach to count as a fix: a source
// package version, or, for running-kernel findings fixed by ABI, the kernel
// ABI threshold. version takes precedence when both are set.
type fixTarget struct {
	version   string
	kernelABI string
}

func (t fixTarget) empty() bool { return t.version == "" && t.kernelABI == "" }

// meetsFix reports whether a published source version reaches the target. A
// kernel ABI target compares the publication's upstream+ABI prefix
// ("6.8.0-149.149" -> "6.8.0-149"). Unparsable input never meets the target.
func (t fixTarget) meetsFix(published string) bool {
	if t.version != "" {
		cmp, err := compareVersions(published, t.version)
		return err == nil && cmp >= 0
	}
	abi, ok := kernelABI(published)
	if !ok {
		return false
	}
	cmp, err := compareVersions(abi, t.kernelABI)
	return err == nil && cmp >= 0
}

// withKernelABI prefixes a remediation detail with the kernel fix ABI when the
// fix is known only as an ABI, so the detail says what to move to.
func (t fixTarget) withKernelABI(detail string) string {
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

	if esmRequired(cands) && !standardFix(cands) {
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

// esmRequired reports whether any candidate advisory signals an Ubuntu
// Pro/ESM-only fix via the OSV ecosystem or availability note.
func esmRequired(cands []candidate) bool {
	for _, c := range cands {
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
