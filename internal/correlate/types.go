// Package correlate holds the shared domain types for HFAI and the package
// state engine that turns an Inventory plus feed data into findings.
//
// The types in this file mirror the contract in docs/architecture.md
// §Shared types. They live here, with no logic, until the planned
// "contract freeze" change moves them into a dedicated shared package; at
// that point this file's type/const definitions move verbatim and the
// engine below keeps importing them from their new home. Field names and
// shapes intentionally match the architecture document so the three
// workstreams (CLI base, correlation, PNG) agree on one seam.
package correlate

// ExposureState is the preserved, distinct classification from
// docs/feasibility.md step 4. Internal logic and scoring always use this
// 7-value set; the 4-value summary label below is derived, never computed
// independently.
type ExposureState string

const (
	NotExposed             ExposureState = "NOT_EXPOSED"
	VulnerableFixAvailable ExposureState = "VULNERABLE_FIX_AVAILABLE"
	VulnerableNoFix        ExposureState = "VULNERABLE_NO_FIX"
	VulnerableDeferred     ExposureState = "VULNERABLE_DEFERRED"
	IgnoredNoFix           ExposureState = "IGNORED_NO_FIX"
	Pending                ExposureState = "PENDING"
	Unknown                ExposureState = "UNKNOWN" // fail-closed default
)

// Exposure-detail markers. ExposureDetail is otherwise free-form text, but
// DetailFixedInstalled is matched exactly by SummaryLabelFor to distinguish
// a NOT_EXPOSED that is "fix already installed" from a bare not-affected.
const (
	DetailNotAffected    = "NOT_AFFECTED"
	DetailDNE            = "DNE"
	DetailFixedInstalled = "FIXED_INSTALLED"
)

// RemediationStatus reports whether a fix is actually reachable on this
// host. It is always a field separate from ExposureState and is never
// inferred from exposure alone.
type RemediationStatus string

const (
	RemediationAvailableAPT        RemediationStatus = "AVAILABLE_APT"
	RemediationRequiresPro         RemediationStatus = "REQUIRES_PRO"
	RemediationPublishedNotEnabled RemediationStatus = "PUBLISHED_NOT_ENABLED"
	RemediationNoVerifiedPath      RemediationStatus = "NO_VERIFIED_PATH"
	RemediationUnknown             RemediationStatus = "UNKNOWN"
)

// Remediation is the result of the host-specific remediation check.
type Remediation struct {
	Status RemediationStatus
	Detail string // short, human-readable, not meant to be parsed
}

// Finding is the per-(CVE, source package, installed version) result of
// correlation. It mirrors docs/architecture.md §Shared types.
type Finding struct {
	CVE, SourcePackage             string
	InstalledVersion, FixedVersion string // FixedVersion "" if n/a
	Exposure                       ExposureState
	ExposureDetail                 string // classification marker
	Annotations                    []string
	Remediation                    Remediation
	KnownExploited                 *bool    // CISA KEV; nil = not checked
	CVSSBaseScore                  *float64 // nil = not available
	CVSSSource                     string   `json:"cvss_source,omitempty"`
	CVSSVersion                    string   `json:"cvss_version,omitempty"`
	CVSSMetricType                 string   `json:"cvss_metric_type,omitempty"`
	Priority                       string   // Canonical priority, "" if unassessed
	Source                         string   // "osv" | "oval" | "cve-tracker" | combinations
	DisclosureDate                 *string  // RFC3339 date CVE was disclosed; nil if not reported by any source
	RebootRequired                 *bool    // true = fix installed but not yet running; false = fix running or n/a; nil = not checked
	// FixedKernelABI is the running-kernel ABI threshold OVAL compares uname
	// against (a Debian EVR such as "0:6.8.0-149"): a kernel at or above it
	// carries the fix. It is set only for running-kernel findings whose fix
	// evidence is an ABI rather than a source package version, and it is never
	// copied into FixedVersion, which stays a source package version.
	FixedKernelABI string

	// Informational marks a Debian "unimportant" finding (design §5.3): Debian
	// classifies these as ineffective or unexploitable in most configurations.
	// The finding keeps its real exposure state (it is still shown and never
	// reads as fixed), but internal/score may give it zero weight under the
	// guarded conditions there. Never set for an Ubuntu finding, so a 24.04
	// score is unchanged.
	Informational bool

	// fixUnverifiable marks a finding whose fix evidence cannot be verified:
	// some reading for the CVE has fix availability that could not be
	// determined, or its readings carry fixed versions/ABIs that cannot be
	// compared. No reboot or publication is then verified against FixedVersion
	// or FixedKernelABI. Internal to correlation; not part of the contract.
	fixUnverifiable bool
}

// SummaryLabel is Issue #7's coarser four-label vocabulary. It is a view
// over ExposureState, produced only by SummaryLabelFor.
type SummaryLabel string

const (
	LabelAffected    SummaryLabel = "AFFECTED"
	LabelFixed       SummaryLabel = "FIXED"
	LabelNotAffected SummaryLabel = "NOT_AFFECTED"
	LabelUnknown     SummaryLabel = "UNKNOWN"
)

// FeedFreshness is surfaced per source so staleness is never silent.
type FeedFreshness struct {
	Source    string
	FetchedAt string // RFC3339
	Stale     bool
}

// CoverageGap records a feed that could not be checked for one or more
// packages. For a primary feed (OSV/OVAL) those packages' exposure is
// unassessed — not merely a Finding marked UNKNOWN, since no Finding may have
// been produced at all for CVEs that feed would have surfaced — so the gap is
// blocking and leaves the scan unavailable. For an advisory-only source (see
// Advisory) the gap is surfaced for transparency but does not block.
type CoverageGap struct {
	FindingCount int    `json:"-"`
	Source       string // "osv" | "oval" | "cve-tracker" | "inventory" | "release"
	Reason       string // e.g. "unavailable, no usable cache"
	// Advisory marks a gap in an optional, non-exposure source — currently the
	// opt-in CVE Tracker cross-check. Such a source can only ever add status
	// nuance on top of OSV/OVAL, never establish exposure, so its failure must
	// stay fail-soft: it is shown as a data-quality note but never makes the
	// assessment unavailable (exit 3) and never drops the OSV/OVAL score. A
	// blocking (primary-feed or inventory) gap leaves this false.
	Advisory bool
}

// Blocking reports whether a gap makes the assessment unavailable. An
// advisory-only gap (an optional cross-check source) does not.
func (g CoverageGap) Blocking() bool { return !g.Advisory }

// HasBlockingGap reports whether any gap in gaps is blocking (i.e. not
// advisory-only), so an advisory-only cross-check failure never flips a
// scan to unavailable on its own.
func HasBlockingGap(gaps []CoverageGap) bool {
	for _, g := range gaps {
		if g.Blocking() {
			return true
		}
	}
	return false
}

// NonRunningKernelImage is an installed bootable kernel image that is not the
// running kernel. Per the maintainer decision (docs/scoring.md §Running kernel
// is the only scored kernel image) only the running kernel image is scored, so
// these images produce no exposure findings and carry no score weight. They are
// recorded for transparency only — an informational list, never a Finding — and
// are never written to the share card, which carries no host inventory data.
type NonRunningKernelImage struct {
	BinaryPackage string
	SourcePackage string
	SourceVersion string
}

// Result is the full output of Correlate. A caller can never present it as
// clean when Coverage is non-empty or Assessable is false.
type Result struct {
	DistroID  string `json:"-"`
	Findings  []Finding
	Coverage  []CoverageGap
	Freshness []FeedFreshness
	// NonRunningKernelImages lists installed kernel images other than the
	// running one. They are informational only: no exposure, no score weight.
	// See NonRunningKernelImage and docs/scoring.md.
	NonRunningKernelImages []NonRunningKernelImage
	// Assessable is false when no primary feed produced usable data at all
	// (total outage): the scan "could not assess" and must never read clean.
	Assessable bool
	// PrimarySources names the exposure-establishing feeds for this run, so the
	// scorer surfaces their freshness by name (e.g. "osv"/"oval" for Ubuntu,
	// "debian-tracker"/"debian-osv" for Debian) instead of assuming Ubuntu's.
	// Empty means the Ubuntu default ("osv", "oval"), keeping that behaviour
	// unchanged.
	PrimarySources []string
	// EndOfLife marks a scan of a release past its security-support window
	// (distro.Release.EndOfStandardSupport). The release is scanned normally —
	// this is never a coverage gap and never makes the scan unavailable — but
	// internal/score raises the final score to the MODERATE floor and the share
	// card shows a generic marker. Supported releases, including every 24.04
	// scan, leave it false.
	EndOfLife bool
	// Notices are release-level advisories that are not coverage gaps: the scan
	// stays assessable, but something about the release qualifies the result.
	// Currently only the end-of-life notice. They are shown in the terminal
	// summary and JSON output, never on the share card.
	Notices []string
}
