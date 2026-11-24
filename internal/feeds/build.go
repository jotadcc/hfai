package feeds

import (
	"context"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
)

// BuildOptions parameterizes BuildFeedSet.
type BuildOptions struct {
	// Codename is the target release, e.g. "noble".
	Codename string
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
}

// BuildFeedSet fetches the configured feeds and assembles a correlate.FeedSet.
// Primary-feed outages are recorded as SourceStatus{Available:false} so the
// engine records a CoverageGap; enrichment and cross-check failures are
// swallowed (fail-soft) so one flaky source never aborts the scan.
func (c *Client) BuildFeedSet(ctx context.Context, opts BuildOptions) correlate.FeedSet {
	fs := correlate.FeedSet{
		Advisories:  map[string][]correlate.Advisory{},
		Remediation: map[string]correlate.RemediationEvidence{},
	}

	// Primary feed: OSV. Availability is decided by fr.Available, not by
	// whether the refresh itself errored: within the staleness window,
	// FetchOSVReport returns valid cached/LKG data alongside a non-nil
	// refresh error, and that data must still be used.
	if adv, report, fr, err := c.FetchOSVReport(ctx, opts.Codename); fr.Available {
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
		for _, pkg := range opts.Packages {
			if !hasNeededAdvisory(fs.Advisories[pkg]) {
				continue
			}
			adv, err := c.CrossCheckTracker(ctx, pkg, opts.Codename)
			if err != nil {
				continue // fall back to OSV/OVAL; never block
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

// hasNeededAdvisory reports whether a primary feed left a `needed` reading for
// the source package: the only status a tracker `ignored` cross-check can
// overrule (§F4). OSV advisories are merged into FeedSet.Advisories above, so
// this reflects the primary-feed readings gathered for this scan. A package
// without a `needed` reading is not worth the tracker's paginated list plus a
// per-CVE detail round-trip.
func hasNeededAdvisory(adv []correlate.Advisory) bool {
	for _, a := range adv {
		if a.Status == "needed" {
			return true
		}
	}
	return false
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
