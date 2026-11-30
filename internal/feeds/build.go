package feeds

import (
	"context"
	"errors"
	"fmt"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/distro"
	"github.com/jotadcc/hfai/internal/inventory"
)

// BuildOptions parameterizes BuildFeedSet.
type BuildOptions struct {
	// Codename is the target release, e.g. "noble". Every fetch below is
	// keyed on Codename directly, so it keeps working even when Release is
	// left unset (e.g. in a test that does not need the registry).
	Codename string
	// Release is the matching registry entry (internal/distro), used only
	// for release-level facts Codename alone doesn't carry (currently: the
	// end-of-standard-support notice and score-floor flag below, which is not
	// a coverage gap). Zero value disables that check, equivalent to a release
	// still in standard support.
	Release distro.Release
	// Packages are the source packages to run the fail-soft CVE Tracker
	// cross-check and the Launchpad remediation check against.
	Packages []string
	// EnableKEV, EnableTrackerCrossCheck and EnableLaunchpad toggle the
	// enrichment / cross-check / remediation sources. The two primary bulk
	// feeds (OSV, OVAL) are always fetched.
	EnableKEV               bool
	EnableTrackerCrossCheck bool
	EnableLaunchpad         bool
	// NVDCVEs, if set, are enriched one request at a time via the NVD API.
	NVDCVEs []string
	// Inventory, when it carries packages, scopes the retained OSV advisories:
	// the streaming parse keeps only advisories the engine can look up for this
	// inventory (correlate.WantedAdvisoryKeys — installed source and binary
	// packages plus kernel aliases), dropping the rest before they are stored.
	// This is the primary memory lever for a scan; an empty Inventory retains
	// every advisory, so non-inventory callers are unaffected. It additionally
	// scopes the tracker cross-check when EnableTrackerCrossCheck is on, to find
	// source packages OVAL reports as `needed` (OVAL is normalized to advisories
	// only at correlation time, so those readings are not yet in
	// FeedSet.Advisories here). Fail-soft: a nil OVAL model simply contributes
	// no OVAL-derived `needed` packages.
	Inventory inventory.Inventory
}

// BuildFeedSet fetches the configured feeds and assembles a correlate.FeedSet.
// Primary-feed outages are recorded as SourceStatus{Available:false} so the
// engine records a blocking CoverageGap. Enrichment failures (KEV, NVD,
// Launchpad) are swallowed (fail-soft). A CVE Tracker cross-check failure is
// fail-soft too — it never aborts the scan — but is recorded as an
// advisory-only CoverageGap so the skipped cross-check is visible rather than
// silent.
func (c *Client) BuildFeedSet(ctx context.Context, opts BuildOptions) correlate.FeedSet {
	fs := correlate.FeedSet{
		Advisories:  map[string][]correlate.Advisory{},
		Remediation: map[string]correlate.RemediationEvidence{},
	}

	// A release past its standard support window still has usable feeds (it is
	// not rejected, see internal/distro), but Canonical stops triaging new CVEs
	// against it. This is deliberately not a coverage gap: the release is
	// scanned normally and every finding is shown, so Assessable follows the
	// usual primary-feed rule (a real outage is still a gap). Instead the result
	// carries a release-level notice and the EndOfLife flag, which raises the
	// score to the MODERATE floor (internal/score) and shows a generic marker on
	// the share card (maintainer decision 2026-11-29, docs/md-design §6).
	if opts.Release.EndOfStandardSupport != "" {
		fs.EndOfLife = true
		fs.Notices = append(fs.Notices, fmt.Sprintf("Unsupported release: security support ended on %s; newer CVEs are not assessed", opts.Release.EndOfStandardSupport))
	}

	// Scope the retained OSV advisories to this inventory when one is supplied.
	// The OSV export carries advisories for every source package on the release
	// (hundreds of thousands); keeping only those the engine can look up for the
	// host's packages and kernel is what keeps a scan's memory in budget. With
	// no inventory (nil keep) every advisory is retained, so other callers and
	// tests are unaffected.
	var keep func(string) bool
	if len(opts.Inventory.Packages) > 0 {
		wanted := correlate.WantedAdvisoryKeys(opts.Inventory)
		keep = func(pkg string) bool { return wanted[pkg] }
	}

	// Primary feed: OSV. Availability is decided by fr.Available, not by
	// whether the refresh itself errored: within the staleness window,
	// FetchOSVReport returns valid cached/LKG data alongside a non-nil
	// refresh error, and that data must still be used.
	if adv, report, fr, err := c.FetchOSVReportFiltered(ctx, opts.Codename, keep); fr.Available {
		mergeAdvisories(fs.Advisories, adv)
		fs.Coverage = append(fs.Coverage, report.Coverage...)
		fs.OSV = correlate.SourceStatus{Available: true}
		fs.Freshness = append(fs.Freshness, freshnessToShared(fr))
		if err != nil {
			fs.OSV.Reason = "refresh failed, using cached data: " + err.Error()
		}
	} else {
		fs.OSV = correlate.SourceStatus{Available: false, Reason: "unavailable, no usable cache"}
		fs.Freshness = append(fs.Freshness, freshnessToShared(fr))
	}

	// Primary feed: OVAL. Same Available-first branching as OSV above.
	if adv, fr, err := c.FetchOVAL(ctx, opts.Codename); fr.Available {
		fs.OVALModel = adv
		fs.OVAL = correlate.SourceStatus{Available: true}
		fs.Freshness = append(fs.Freshness, freshnessToShared(fr))
		if err != nil {
			fs.OVAL.Reason = "refresh failed, using cached data: " + err.Error()
		}
	} else {
		fs.OVAL = correlate.SourceStatus{Available: false, Reason: "unavailable, no usable cache"}
		fs.Freshness = append(fs.Freshness, freshnessToShared(fr))
	}

	// Cross-check: CVE Tracker (fail-soft). Scoped to the source packages a
	// primary feed already reports as `needed`: that is the exact conflict this
	// policy resolves — a tracker `ignored` overruling an OSV/OVAL `needed`
	// (§F4). Each cross-check is a paginated list plus a detail request per
	// CVE, so running it against every installed source package would make a
	// real-host scan extremely slow (and each package can hit its own timeout)
	// for packages where no `needed` reading exists to overrule. A tracker
	// error stays fail-soft and never aborts the scan.
	if opts.EnableTrackerCrossCheck {
		// OSV advisories are already in fs.Advisories; OVAL readings are only
		// normalized to advisories at correlation time, so an OVAL-only `needed`
		// package (including when OSV is unavailable) would be missed. Pull the
		// OVAL-derived `needed` source packages here so they are cross-checked
		// too, intersected with opts.Packages below. A nil OVAL model yields an
		// empty set (fail-soft).
		var ovalNeeded map[string]bool
		if fs.OVALModel != nil {
			ovalNeeded = fs.OVALModel.NeededSourcePackages(opts.Inventory)
		}
		for _, pkg := range opts.Packages {
			// Kernel source packages carry thousands of CVEs, each needing its
			// own detail request, and the running kernel's exposure is already
			// established by OSV/OVAL. They are out of the cross-check scope.
			if correlate.IsKernelSourcePackage(pkg) {
				continue
			}
			if !hasNeededAdvisory(fs.Advisories[pkg]) && !ovalNeeded[pkg] {
				continue
			}
			adv, err := c.CrossCheckTracker(ctx, pkg, opts.Codename)
			if err != nil {
				// Fail-soft: fall back to OSV/OVAL and never block the scan, but
				// record a visible (advisory-only) coverage gap so the skipped
				// cross-check is not swallowed silently.
				fs.Coverage = append(fs.Coverage, correlate.CoverageGap{
					Source:   "cve-tracker",
					Reason:   trackerGapReason(pkg, err),
					Advisory: true,
				})
				continue
			}
			if len(adv) > 0 {
				fs.Advisories[pkg] = append(fs.Advisories[pkg], adv...)
			}
		}
	}

	// Enrichment: CISA KEV.
	if opts.EnableKEV {
		if set, fr, err := c.FetchKEV(ctx); err == nil {
			fs.KEV = set
			fs.Freshness = append(fs.Freshness, freshnessToShared(fr))
		}
	}

	// Enrichment: NVD (per CVE).
	for _, cve := range opts.NVDCVEs {
		if m, _, err := c.FetchNVD(ctx, cve); err == nil {
			if fs.NVD == nil {
				fs.NVD = map[string]float64{}
			}
			for k, v := range m {
				fs.NVD[k] = v
			}
		}
	}

	// Remediation evidence: Launchpad (fail-soft; absence => UNKNOWN later).
	if opts.EnableLaunchpad {
		for _, pkg := range opts.Packages {
			ev, err := c.PublishedSources(ctx, pkg, opts.Codename)
			if err != nil {
				continue
			}
			fs.Remediation[pkg] = ev
		}
	}

	return fs
}

// hasNeededAdvisory reports whether a `needed` reading is present for the
// source package: the only status a tracker `ignored` cross-check can overrule
// (§F4). It is applied to the OSV advisories merged into FeedSet.Advisories
// above; OVAL-derived `needed` packages are checked separately via
// OVALModel.NeededSourcePackages, since OVAL is normalized to advisories only
// at correlation time. A package without a `needed` reading is not worth the
// tracker's paginated list plus a per-CVE detail round-trip.
func hasNeededAdvisory(adv []correlate.Advisory) bool {
	for _, a := range adv {
		if a.Status == "needed" {
			return true
		}
	}
	return false
}

// trackerGapReason builds a concise reason for a failed CVE Tracker
// cross-check of one source package: the package name plus the HTTP status
// when the endpoint answered with one (e.g. 422 or 500), the package name
// plus "invalid response" when a 200 body did not parse, and otherwise
// "request failed" for a transport error. The Source ("cve-tracker") is added
// by the renderer, so the reason itself stays short.
func trackerGapReason(pkg string, err error) string {
	var se *cache.StatusError
	var ve *cache.ValidationError
	switch {
	case errors.As(err, &se):
		return fmt.Sprintf("%s: HTTP %d", pkg, se.Status)
	case errors.As(err, &ve):
		return fmt.Sprintf("%s: invalid response", pkg)
	default:
		return fmt.Sprintf("%s: request failed", pkg)
	}
}

func mergeAdvisories(dst, src map[string][]correlate.Advisory) {
	for pkg, adv := range src {
		dst[pkg] = append(dst[pkg], adv...)
	}
}

func freshnessToShared(fr cache.Freshness) correlate.FeedFreshness {
	ff := fr.ToFeedFreshness()
	return correlate.FeedFreshness{Source: ff.Source, FetchedAt: ff.FetchedAt, Stale: ff.Stale}
}
