package correlate

import "context"

// This file defines the normalized feed input the engine consumes. The
// feeds package (internal/feeds) fetches and parses the raw OSV tarball,
// OVAL bz2, CVE Tracker JSON, Launchpad, CISA KEV and NVD responses and
// converts them into these shapes, so the engine depends only on this
// contract and never on a particular feed's wire format.

// Advisory is one normalized affected/fixed record for a source package on
// the target release, regardless of which feed produced it. OSV and OVAL
// carry range or fixed-version evidence; the CVE Tracker carries the full
// status taxonomy verbatim.
type OSVRange struct {
	Type   string
	Events []map[string]string
}

type Advisory struct {
	Ranges        []OSVRange
	CVE           string
	SourcePackage string
	BinaryPackage string
	BinaryVersion string
	// Status is the CVE Tracker vocabulary: released / needed / deferred /
	// ignored / pending / needs-triage / not-affected / DNE. OSV and OVAL
	// use "released" when a fixed version is present.
	Status       string
	FixedVersion string // "" when Status carries no fix
	Source       string // "osv" | "oval" | "cve-tracker"
	Priority     string // Canonical priority, "" if the source did not carry one
	// Ecosystem is the OSV ecosystem string, e.g. "Ubuntu:24.04:LTS" (main
	// archive) or "Ubuntu:Pro:24.04:LTS" (ESM/Pro). "" for OVAL/tracker.
	Ecosystem string
	// Availability is the OSV ecosystem_specific.availability note, e.g.
	// "No subscription required" or an Ubuntu Pro availability line. "" for
	// OVAL/tracker.
	Availability   string
	DisclosureDate *string  // RFC3339 (or date-only) disclosure date, nil if the source did not carry one
	CVSSBaseScore  *float64 // from the source if it carried CVSS, nil otherwise
	// FixedKernelABI is the OVAL running-kernel ABI threshold (see
	// Finding.FixedKernelABI). "" for every non-kernel advisory.
	FixedKernelABI string
	// Annotations are free-form notes the provider attached to this reading
	// (e.g. a Debian DSA/DLA id, "release-level verdict (Debian tracker)", or
	// "debian: package out of security support"). They are merged, deduplicated,
	// onto the resulting Finding. Empty for Ubuntu OSV/OVAL readings.
	Annotations []string
	// Informational marks a Debian "unimportant" reading (design §5.3): the
	// finding keeps its real exposure state but may be scored at zero weight
	// under the guarded conditions in internal/score. Never set for Ubuntu.
	Informational bool
	// PublicationNote is the Debian tracker's verified publication evidence for
	// this reading (design §5.5): "fix published in <suite> <version>", set only
	// for a resolved row when the host suite or <codename>-security carries a
	// version at or above the row's valid fixed version. It proves only that
	// Debian published a fix, never that the host can install it, so it surfaces
	// as the detail of an UNKNOWN remediation and never as AVAILABLE_APT. Empty
	// for every other reading and for Ubuntu.
	PublicationNote string
}

// PrimarySource is one feed a family treats as establishing exposure. The
// provider fills one entry per primary (Ubuntu: osv, oval; Debian 12/13:
// debian-tracker, debian-osv; Debian 11: debian-osv only). Any listed primary
// unavailable is a blocking CoverageGap, so a partial outage is not
// assessable. See FeedSet.Primary.
type PrimarySource struct {
	Name   string
	Status SourceStatus
}

// PublishedSource is one Launchpad getPublishedSources entry, reduced to the
// fields the remediation check needs.
type PublishedSource struct {
	Version string
	Pocket  string // "Release" | "Updates" | "Security" | "Proposed" | "Backports"
	Status  string // "Published" | ...
}

// RemediationEvidence is the Launchpad/host-repository evidence gathered for
// a source package. Checked is false when no evidence was gathered at all
// (the check was not run or was unavailable), which must degrade remediation
// to UNKNOWN rather than assuming a fix is published.
type RemediationEvidence struct {
	Checked   bool
	Published []PublishedSource
}

// SourceStatus reports whether a primary bulk feed produced usable data for
// this run.
type SourceStatus struct {
	Available bool
	Reason    string // when unavailable, e.g. "unavailable, no usable cache"
}

// FeedSet is the complete normalized feed input to Correlate.
type FeedSet struct {
	EnrichSeverity func(context.Context, *Result) `json:"-"`
	OVALModel      *OVALModel
	// Advisories is keyed by source package name.
	Advisories map[string][]Advisory

	// KEV is nil when CISA KEV was not checked; otherwise it holds the set of
	// known-exploited CVE IDs (present key => exploited). An absent key in a
	// non-nil map means "checked, not known-exploited".
	KEV map[string]bool

	// NVD is nil when NVD was not consulted; otherwise it maps CVE ID to a
	// CVSS base score. An absent key means "not available".
	NVD map[string]float64

	// Remediation is keyed by source package name; a missing entry means the
	// remediation check was not run for that package.
	Remediation map[string]RemediationEvidence

	// OSV and OVAL report the two primary bulk feeds' availability. If either
	// is unavailable with no usable cache, correlation records a CoverageGap.
	// They are the Ubuntu view: a provider that fills Primary (e.g. Debian)
	// leaves these zero and lists its primaries there instead.
	OSV  SourceStatus
	OVAL SourceStatus

	// Primary generalizes the OSV/OVAL pair to a per-family list of
	// exposure-establishing feeds (design §3). When non-empty it replaces the
	// OSV/OVAL fields for the gap/assessability decision: every listed primary
	// must be available and there must be no blocking gap, exactly as the
	// Ubuntu rule. Empty keeps the legacy OSV/OVAL behaviour unchanged.
	Primary []PrimarySource

	// Coverage contains gaps identified while parsing primary feeds.
	Coverage []CoverageGap

	// EndOfLife and Notices describe a scan of a release past its security
	// support window. The release is still scanned normally (this is never a
	// coverage gap), but EndOfLife drives the MODERATE score floor and the
	// generic share-card marker, and Notices carries the release-level notice
	// shown to the user. Both are filled by the feeds provider from the
	// registry and copied unchanged onto the Result; supported releases leave
	// them zero.
	EndOfLife bool
	Notices   []string

	// Freshness is surfaced unchanged on the Result.
	Freshness []FeedFreshness
}
