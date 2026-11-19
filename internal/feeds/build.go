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

	// Primary feed: OSV.
	if adv, fr, err := c.FetchOSV(ctx, opts.Codename); err == nil {
		mergeAdvisories(fs.Advisories, adv)
		fs.OSV = correlate.SourceStatus{Available: fr.Available}
		fs.Freshness = append(fs.Freshness, freshnessToShared(fr))
		if !fr.Available {
			fs.OSV.Reason = "cache older than staleness window"
		}
	} else {
		fs.OSV = correlate.SourceStatus{Available: false, Reason: "unavailable, no usable cache"}
	}

	// Primary feed: OVAL.
	if adv, fr, err := c.FetchOVAL(ctx, opts.Codename); err == nil {
		mergeAdvisories(fs.Advisories, adv)
		fs.OVAL = correlate.SourceStatus{Available: fr.Available}
		fs.Freshness = append(fs.Freshness, freshnessToShared(fr))
		if !fr.Available {
			fs.OVAL.Reason = "cache older than staleness window"
		}
	} else {
		fs.OVAL = correlate.SourceStatus{Available: false, Reason: "unavailable, no usable cache"}
	}

	// Cross-check: CVE Tracker (fail-soft).
	if opts.EnableTrackerCrossCheck {
		for _, pkg := range opts.Packages {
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

func mergeAdvisories(dst, src map[string][]correlate.Advisory) {
	for pkg, adv := range src {
		dst[pkg] = append(dst[pkg], adv...)
	}
}

func freshnessToShared(fr cache.Freshness) correlate.FeedFreshness {
	ff := fr.ToFeedFreshness()
	return correlate.FeedFreshness{Source: ff.Source, FetchedAt: ff.FetchedAt, Stale: ff.Stale}
}
