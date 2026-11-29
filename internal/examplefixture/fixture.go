// Package examplefixture provides the synthetic example scan.
package examplefixture

import (
	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/score"
	"time"
)

func sp(s string) *string { return &s }
func bp(b bool) *bool     { return &b }

// now matches the Options.Now internal/render/render_test.go uses to build
// summary.golden, so the --recent 7d window selects the same findings.
var Now = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

func fnd(cve, pkg, prio string, st correlate.ExposureState, rem correlate.RemediationStatus, date string) correlate.Finding {
	f := correlate.Finding{CVE: cve, SourcePackage: pkg, InstalledVersion: "1.0-1", Exposure: st, Priority: prio, Remediation: correlate.Remediation{Status: rem}}
	if date != "" {
		f.DisclosureDate = sp(date)
	}
	return f
}

// sample is internal/render/render_test.go's sample(), duplicated here: a
// kernel with a pending fix, a known-exploited finding with no fix, an
// unknown finding, and some clean ones. Every ID is CVE-SYNTHETIC-*.
func Sample() ([]correlate.Finding, score.Result) {
	k1 := fnd("CVE-SYNTHETIC-0001", "linux-signed", "high", correlate.VulnerableFixAvailable, correlate.RemediationNoVerifiedPath, "2026-11-18T00:00:00Z")
	k1.FixedKernelABI = "0:6.8.0-149"
	k2 := fnd("CVE-SYNTHETIC-0002", "linux", "medium", correlate.VulnerableFixAvailable, correlate.RemediationNoVerifiedPath, "20260301")
	k2.FixedKernelABI = "0:6.8.0-149"
	exploited := fnd("CVE-SYNTHETIC-0003", "pkg-1", "critical", correlate.VulnerableNoFix, correlate.RemediationUnknown, "2026-11-19")
	exploited.KnownExploited = bp(true)
	fs := []correlate.Finding{
		k1, k2, exploited,
		fnd("CVE-SYNTHETIC-0004", "pkg-2", "low", correlate.Unknown, correlate.RemediationUnknown, ""),
		fnd("CVE-SYNTHETIC-0005", "pkg-3", "high", correlate.NotExposed, correlate.RemediationUnknown, "2026-11-10"),
		fnd("CVE-SYNTHETIC-0006", "pkg-4", "medium", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT, "not a date"),
	}
	fresh := []correlate.FeedFreshness{{Source: "osv", FetchedAt: "2026-11-19T00:00:00Z"}, {Source: "oval", FetchedAt: "2026-11-19T00:00:00Z"}}
	return fs, score.Score(correlate.Result{Findings: fs, Assessable: true, Freshness: fresh})
}
