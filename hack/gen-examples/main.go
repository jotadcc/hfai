// Command gen-examples renders the files under examples/ by driving the real
// internal/render and internal/share packages against a synthetic fixture.
// The fixture mirrors internal/render/render_test.go's sample() (which that
// package's test file cannot be imported from outside the package) so the
// generated terminal output matches internal/render/testdata/summary.golden
// byte-for-byte. It makes no network calls and inspects no host state.
//
// Run with: go run ./hack/gen-examples
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/render"
	"github.com/jotadcc/hfai/internal/score"
	"github.com/jotadcc/hfai/internal/share"
)

func sp(s string) *string { return &s }
func bp(b bool) *bool     { return &b }

// now matches the Options.Now internal/render/render_test.go uses to build
// summary.golden, so the --recent 7d window selects the same findings.
var now = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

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
func sample() ([]correlate.Finding, score.Result) {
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

func main() {
	dir := "examples"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fail(err)
	}
	fs, res := sample()

	if err := writeSummary(filepath.Join(dir, "summary.txt"), res, fs, render.Options{Width: 80, Now: now}); err != nil {
		fail(err)
	}
	if err := writeSummary(filepath.Join(dir, "summary-recent.txt"), res, fs, render.Options{Width: 80, Now: now, Recent: 7 * 24 * time.Hour, RecentLabel: "7d"}); err != nil {
		fail(err)
	}

	verdict, err := share.VerdictFor(res.Level, res.Unavailable)
	if err != nil {
		fail(err)
	}
	card := share.Card{
		Score:       res.Score,
		Level:       res.Level,
		Verdict:     verdict,
		Confidence:  res.Confidence,
		Unavailable: res.Unavailable,
		Example:     true,
		Counts:      share.SeverityCounts{Critical: res.Counts.Critical, High: res.Counts.High, Medium: res.Counts.Medium},
		HFAIVersion: "dev",
		CreatedAt:   now,
	}
	if err := share.WriteFile(filepath.Join(dir, "share-card.png"), card); err != nil {
		fail(err)
	}
	fmt.Println("wrote", dir)
}

func writeSummary(path string, res score.Result, fs []correlate.Finding, opts render.Options) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return render.Summary(f, res, fs, nil, opts)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
