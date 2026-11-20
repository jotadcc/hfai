package score

// Every Finding, Result and package name in this file is SYNTHETIC: CVE IDs
// are CVE-SYNTHETIC-*, packages are pkg-N (kernel sources use real Ubuntu
// naming so the component logic runs as on a host), and the sets mirror the
// worked examples in docs/scoring.md. Nothing here is a capture.

import (
	"fmt"
	"math"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/share"
)

func bp(b bool) *bool       { return &b }
func fp(f float64) *float64 { return &f }

func freshOK() []correlate.FeedFreshness {
	return []correlate.FeedFreshness{{Source: "osv", FetchedAt: "2026-11-19T00:00:00Z"}, {Source: "oval", FetchedAt: "2026-11-19T00:00:00Z"}}
}

// fnd builds a finding for CVE n in package pkg.
func fnd(n int, pkg, priority string, state correlate.ExposureState, rem correlate.RemediationStatus) correlate.Finding {
	return correlate.Finding{
		CVE: fmt.Sprintf("CVE-SYNTHETIC-%04d", n), SourcePackage: pkg, InstalledVersion: "1.0-1",
		Exposure: state, Priority: priority, Remediation: correlate.Remediation{Status: rem},
	}
}

func kev(f correlate.Finding) correlate.Finding { f.KnownExploited = bp(true); return f }

// many returns n findings with distinct CVEs, in distinct packages unless
// samePkg is set.
func many(n int, samePkg bool, priority string, state correlate.ExposureState, rem correlate.RemediationStatus) []correlate.Finding {
	var fs []correlate.Finding
	for i := 1; i <= n; i++ {
		pkg := fmt.Sprintf("pkg-%d", i)
		if samePkg {
			pkg = "pkg-1"
		}
		fs = append(fs, fnd(i, pkg, priority, state, rem))
	}
	return fs
}

func run(findings ...correlate.Finding) Result {
	return Score(correlate.Result{Findings: findings, Assessable: true, Freshness: freshOK()})
}

func TestScoreTable(t *testing.T) {
	cases := []struct {
		name       string
		findings   []correlate.Finding
		score      int
		level      string
		confidence string
		floor      bool
	}{
		// docs/scoring.md worked examples 1-4.
		{"example 1: one high, fix available, no KEV", []correlate.Finding{fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT)}, 35, LevelModerate, ConfidenceHigh, false},
		{"example 2: critical, KEV, no verified path", []correlate.Finding{kev(fnd(1, "pkg-1", "critical", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath))}, 85, LevelCritical, ConfidenceHigh, true},
		{"example 3: twelve low, fix available", many(12, false, "low", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT), 19, LevelLow, ConfidenceHigh, false},
		{"example 4: three UNKNOWN", many(3, false, "", correlate.Unknown, correlate.RemediationUnknown), 22, LevelLow, ConfidenceLow, false},

		// Edge cases.
		{"no findings", nil, 0, LevelLow, ConfidenceHigh, false},
		{"only clean findings", []correlate.Finding{fnd(1, "pkg-1", "critical", correlate.NotExposed, correlate.RemediationUnknown)}, 0, LevelLow, ConfidenceHigh, false},
		{"KEV with no fix, low priority", []correlate.Finding{kev(fnd(1, "pkg-1", "low", correlate.VulnerableNoFix, correlate.RemediationUnknown))}, 85, LevelCritical, ConfidenceHigh, true},
		{"KEV on an UNKNOWN exposure: no floor", []correlate.Finding{kev(fnd(1, "pkg-1", "low", correlate.Unknown, correlate.RemediationUnknown))}, 20, LevelLow, ConfidenceLow, false},
		{"KEV on a clean finding: no floor", []correlate.Finding{kev(fnd(1, "pkg-1", "critical", correlate.NotExposed, correlate.RemediationUnknown))}, 0, LevelLow, ConfidenceHigh, false},
		{"KEV above the floor keeps its score", []correlate.Finding{
			kev(fnd(1, "pkg-1", "critical", correlate.VulnerableFixAvailable, correlate.RemediationNoVerifiedPath)),
			kev(fnd(2, "pkg-2", "critical", correlate.VulnerableFixAvailable, correlate.RemediationNoVerifiedPath)),
			kev(fnd(3, "pkg-3", "critical", correlate.VulnerableFixAvailable, correlate.RemediationNoVerifiedPath)),
		}, 100, LevelCritical, ConfidenceHigh, false}, // 60 + 42 + 30 = 132 -> 100
		{"three KEV no-fix criticals stay at the floor", []correlate.Finding{
			kev(fnd(1, "pkg-1", "critical", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath)),
			kev(fnd(2, "pkg-2", "critical", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath)),
			kev(fnd(3, "pkg-3", "critical", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath)),
		}, 85, LevelCritical, ConfidenceHigh, true}, // 31.625 + 22.1375 + 15.8125 = 69.575 -> 70 -> floor 85
		{"flood of 50 low in 50 packages", many(50, false, "low", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT), 29, LevelModerate, ConfidenceHigh, false},
		{"flood of 50 low in one package: one contribution", many(50, true, "low", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT), 5, LevelLow, ConfidenceHigh, false},
		{"example 6: twelve low in one package", many(12, true, "low", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT), 5, LevelLow, ConfidenceHigh, false},
		{"example 7: one high with no fix yet", []correlate.Finding{fnd(1, "pkg-1", "high", correlate.VulnerableNoFix, correlate.RemediationUnknown)}, 9, LevelLow, ConfidenceHigh, false},
		{"kernel duplicate: same CVE under linux and linux-signed counts once", []correlate.Finding{
			fnd(1, "linux", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
			fnd(1, "linux-signed", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
			fnd(1, "linux-meta", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
		}, 35, LevelModerate, ConfidenceHigh, false},
		{"HWE kernel is its own component", []correlate.Finding{
			fnd(1, "linux-signed", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
			fnd(1, "linux-signed-hwe-6.14", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
		}, 60, LevelHigh, ConfidenceHigh, false}, // 35 + 24.5
		{"same CVE in two packages counts in each", []correlate.Finding{
			fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
			fnd(1, "pkg-2", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
		}, 60, LevelHigh, ConfidenceHigh, false},
		{"UNKNOWN is never clean", []correlate.Finding{fnd(1, "pkg-1", "", correlate.Unknown, correlate.RemediationUnknown)}, 10, LevelLow, ConfidenceLow, false},
		{"unresolved running kernel (no CVE) counts", []correlate.Finding{{SourcePackage: "linux", Exposure: correlate.Unknown, Remediation: correlate.Remediation{Status: correlate.RemediationUnknown}}}, 10, LevelLow, ConfidenceLow, false},
		{"PENDING contributes at the no-fix weight", []correlate.Finding{fnd(1, "pkg-1", "high", correlate.Pending, correlate.RemediationUnknown)}, 9, LevelLow, ConfidenceHigh, false},
		{"IGNORED_NO_FIX contributes at the no-fix weight", []correlate.Finding{fnd(1, "pkg-1", "high", correlate.IgnoredNoFix, correlate.RemediationUnknown)}, 9, LevelLow, ConfidenceHigh, false},
		{"VULNERABLE_DEFERRED contributes at the no-fix weight", []correlate.Finding{fnd(1, "pkg-1", "high", correlate.VulnerableDeferred, correlate.RemediationUnknown)}, 9, LevelLow, ConfidenceHigh, false},
		{"KEV floor on PENDING", []correlate.Finding{kev(fnd(1, "pkg-1", "low", correlate.Pending, correlate.RemediationUnknown))}, 85, LevelCritical, ConfidenceHigh, true},
		{"KEV floor on IGNORED_NO_FIX", []correlate.Finding{kev(fnd(1, "pkg-1", "low", correlate.IgnoredNoFix, correlate.RemediationUnknown))}, 85, LevelCritical, ConfidenceHigh, true},
		{"KEV floor on VULNERABLE_DEFERRED", []correlate.Finding{kev(fnd(1, "pkg-1", "low", correlate.VulnerableDeferred, correlate.RemediationUnknown))}, 85, LevelCritical, ConfidenceHigh, true},
		{"KEV floor on VULNERABLE_FIX_AVAILABLE", []correlate.Finding{kev(fnd(1, "pkg-1", "low", correlate.VulnerableFixAvailable, correlate.RemediationUnknown))}, 85, LevelCritical, ConfidenceHigh, true},
		{"empty exposure fails closed to UNKNOWN", []correlate.Finding{fnd(1, "pkg-1", "low", "", correlate.RemediationUnknown)}, 10, LevelLow, ConfidenceLow, false},
		{"unrecognized exposure fails closed to UNKNOWN", []correlate.Finding{fnd(1, "pkg-1", "low", "SOMETHING_NEW", correlate.RemediationUnknown)}, 10, LevelLow, ConfidenceLow, false},
		{"one stale package with 3000 high CVEs counts once", many(3000, true, "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown), 35, LevelModerate, ConfidenceHigh, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := run(tc.findings...)
			if r.Score != tc.score || r.Level != tc.level || r.Confidence != tc.confidence || (r.Explain.KEVFloor != nil) != tc.floor || r.Unavailable {
				t.Fatalf("score %d level %s confidence %s floor %v unavailable %v; want %d %s %s %v",
					r.Score, r.Level, r.Confidence, r.Explain.KEVFloor != nil, r.Unavailable, tc.score, tc.level, tc.confidence, tc.floor)
			}
			if r.Verdict != VerdictFor(r.Level, false) {
				t.Errorf("verdict %q does not match level %s", r.Verdict, r.Level)
			}
			checkExplainAddsUp(t, r)
		})
	}
}

// checkExplainAddsUp verifies that the explanation reproduces the score.
func checkExplainAddsUp(t *testing.T, r Result) {
	t.Helper()
	e := r.Explain
	var top, tailSum float64
	ranked := 0
	seen := map[string]bool{}
	for i, c := range e.Contributions {
		if !c.Ranked {
			// Unranked contributions come after all ranked ones and belong to a
			// package that is already ranked.
			if c.Rank != 0 || c.WeightPercent != 0 || !seen[c.Component] || c.RankedAsRank < 1 || c.RankedAsRank > ranked ||
				e.Contributions[c.RankedAsRank-1].Component != c.Component {
				t.Errorf("unranked contribution %+v", c)
			}
			continue
		}
		if seen[c.Component] {
			t.Errorf("package %s ranked twice", c.Component)
		}
		seen[c.Component] = true
		ranked++
		if c.Rank != ranked || i != ranked-1 {
			t.Errorf("contribution %d has rank %d", i, c.Rank)
		}
		if i > 0 && c.Points > e.Contributions[i-1].Points {
			t.Errorf("ranked contributions not sorted at rank %d", c.Rank)
		}
		if ranked <= 5 {
			if c.WeightPercent != int(rankWeights[ranked-1]) {
				t.Errorf("rank %d weight %d", c.Rank, c.WeightPercent)
			}
			top += c.Weighted
		} else {
			if c.WeightPercent != tailPercent {
				t.Errorf("rank %d weight %d, want tail %d", c.Rank, c.WeightPercent, tailPercent)
			}
			tailSum += c.Points
		}
	}
	const eps = 1e-6
	if d := top - e.TopPoints; d > eps || d < -eps {
		t.Errorf("top points %v, sum of weighted ranks %v", e.TopPoints, top)
	}
	if d := tailSum - e.Tail.Sum; d > eps || d < -eps {
		t.Errorf("tail sum %v, want %v", e.Tail.Sum, tailSum)
	}
	raw := int(e.TopPoints + e.Tail.Points + 0.5)
	if raw > 100 {
		raw = 100
	}
	if raw != e.Raw {
		t.Errorf("raw %d, explanation adds up to %d", e.Raw, raw)
	}
	if e.Final != r.Score && !r.Unavailable {
		t.Errorf("final %d, score %d", e.Final, r.Score)
	}
}

func TestExplainShowsEveryStep(t *testing.T) {
	r := run(kev(fnd(1, "pkg-1", "critical", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath)),
		fnd(2, "pkg-2", "low", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT))
	c := r.Explain.Contributions[0]
	// 55 x KEV 200% x no-verified-path 115% x no-fix 25% = 31.625 (the no-fix
	// factor applies before the cap), rank 1.
	if c.Base != 55 || c.BaseSource != "priority" || c.KEVPercent != 200 || c.RemediationPercent != 115 || c.RebootPercent != 100 || c.NoFixPercent != 25 ||
		c.Points != 31.625 || c.Capped || c.Rank != 1 || c.WeightPercent != 100 || c.Weighted != 31.625 {
		t.Fatalf("rank 1: %+v", c)
	}
	c = r.Explain.Contributions[1]
	if c.Base != 5 || c.Points != 5 || c.NoFixPercent != 100 || c.Rank != 2 || c.WeightPercent != 70 || c.Weighted != 3.5 {
		t.Fatalf("rank 2: %+v", c)
	}
	if e := r.Explain; e.Raw != 35 || e.KEVFloor == nil || e.KEVFloor.CVE != "CVE-SYNTHETIC-0001" || e.Final != 85 {
		t.Fatalf("explain: %+v", e)
	}

	// One package with 12 CVEs: one ranked, the other 11 listed with the CVE
	// that represents the package.
	e6 := run(many(12, true, "low", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT)...).Explain
	if len(e6.Contributions) != 12 || !e6.Contributions[0].Ranked {
		t.Fatalf("example 6 contributions: %+v", e6.Contributions)
	}
	for _, c := range e6.Contributions[1:] {
		if c.Ranked || c.RankedAs != e6.Contributions[0].CVE || c.RankedAsRank != 1 || c.Points != 5 {
			t.Fatalf("unranked contribution: %+v", c)
		}
	}

	// Tail: 50 low findings, ranks 6-50 at 15%, capped at 15.
	e := run(many(50, false, "low", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT)...).Explain
	if e.TopPoints != 14 || e.Tail.Count != 45 || e.Tail.Sum != 225 || e.Tail.Points != 15 || !e.Tail.Capped {
		t.Fatalf("tail: %+v top %v", e.Tail, e.TopPoints)
	}
	// Example 3 tail is not capped: 0.15 x 35 = 5.25.
	e = run(many(12, false, "low", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT)...).Explain
	if e.Tail.Points != 5.25 || e.Tail.Capped || e.Raw != 19 {
		t.Fatalf("example 3 tail: %+v raw %d", e.Tail, e.Raw)
	}
}

func TestBaseAndUncertaintyFloor(t *testing.T) {
	cases := []struct {
		name     string
		priority string
		cvss     *float64
		known    int // base with a resolved exposure
	}{
		{"negligible", "negligible", nil, 2}, {"low", "low", nil, 5}, {"medium", "medium", nil, 15},
		{"high", "high", nil, 35}, {"critical", "critical", nil, 55}, {"priority case-insensitive", "High", nil, 35},
		{"cvss 0.1", "", fp(0.1), 5}, {"cvss 3.9", "", fp(3.9), 5}, {"cvss 4.0", "", fp(4.0), 15}, {"cvss 6.9", "", fp(6.9), 15},
		{"cvss 7.0", "", fp(7.0), 35}, {"cvss 8.9", "", fp(8.9), 35}, {"cvss 9.0", "", fp(9.0), 55}, {"cvss 10", "", fp(10), 55},
		{"no severity", "", nil, 10}, {"unrecognized priority", "untriaged", nil, 10}, {"cvss 0", "", fp(0), 10}, {"cvss out of range", "", fp(11), 10},
		{"priority wins over cvss", "low", fp(9.8), 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := correlate.Finding{CVE: "CVE-SYNTHETIC-0001", SourcePackage: "pkg-1", Priority: tc.priority, CVSSBaseScore: tc.cvss, Exposure: correlate.VulnerableFixAvailable}
			if got, _, _ := baseFor(f); got != tc.known {
				t.Errorf("resolved: base %d, want %d", got, tc.known)
			}
			// UNKNOWN exposure: max(known, 10), never lower than a known severity.
			f.Exposure = correlate.Unknown
			want := tc.known
			if want < 10 {
				want = 10
			}
			if got, _, _ := baseFor(f); got != want {
				t.Errorf("unknown: base %d, want %d", got, want)
			}
		})
	}
}

func TestModifiers(t *testing.T) {
	for _, tc := range []struct {
		rem         correlate.RemediationStatus
		kev, reboot bool
		want        float64
	}{
		{correlate.RemediationAvailableAPT, false, false, 35},
		{correlate.RemediationPublishedNotEnabled, false, false, 38.5},
		{correlate.RemediationRequiresPro, false, false, 40.25},
		{correlate.RemediationNoVerifiedPath, false, false, 40.25},
		{correlate.RemediationUnknown, false, false, 35},
		{correlate.RemediationAvailableAPT, false, true, 36.75},
		{correlate.RemediationNoVerifiedPath, false, true, 42.2625},
		{correlate.RemediationAvailableAPT, true, false, 60}, // 70, capped
	} {
		f := fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, tc.rem)
		if tc.kev {
			f.KnownExploited = bp(true)
		}
		if tc.reboot {
			f.RebootRequired = bp(true)
		}
		if got := run(f).Explain.Contributions[0].Points; got != tc.want {
			t.Errorf("%s kev=%v reboot=%v: points %v, want %v", tc.rem, tc.kev, tc.reboot, got, tc.want)
		}
	}
	// KEV false/nil and reboot false/nil are neutral.
	f := fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT)
	f.KnownExploited, f.RebootRequired = bp(false), bp(false)
	if got := run(f).Explain.Contributions[0].Points; got != 35 {
		t.Errorf("neutral flags: %v", got)
	}
}

func TestGroupingPerCVEAndComponent(t *testing.T) {
	// The same CVE in two installed versions of one package counts once, at
	// its highest reading.
	a := fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT)
	b := fnd(1, "pkg-1", "high", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath)
	b.InstalledVersion = "2.0-1"
	r := run(a, b)
	if len(r.Explain.Contributions) != 1 || r.Explain.Contributions[0].Points != 35 || r.Checked != 2 || r.Explain.Contributions[0].Readings != 2 {
		t.Fatalf("contributions %+v checked %d", r.Explain.Contributions, r.Checked)
	}
	// On a points tie the UNKNOWN reading is kept (never hidden as resolved).
	c := fnd(2, "pkg-1", "", correlate.VulnerableFixAvailable, correlate.RemediationUnknown) // base 10
	d := fnd(2, "pkg-1", "", correlate.Unknown, correlate.RemediationUnknown)                // base 10
	d.InstalledVersion = "2.0-1"
	if r := run(c, d); r.Resolved != 1 || r.Checked != 2 || r.Explain.Contributions[0].Exposure != string(correlate.Unknown) {
		t.Fatalf("tie: resolved %d checked %d %+v", r.Resolved, r.Checked, r.Explain.Contributions)
	}
	// Kernel components.
	for src, want := range map[string]string{
		"linux": "linux", "linux-signed": "linux", "linux-meta": "linux",
		"linux-hwe-6.14": "linux-hwe-6.14", "linux-signed-hwe-6.14": "linux-hwe-6.14", "linux-meta-hwe-6.14": "linux-hwe-6.14",
		"linux-firmware": "linux-firmware", "linux-base": "linux-base", "": "(unresolved)",
	} {
		if got := componentOf(correlate.Finding{SourcePackage: src}); got != want {
			t.Errorf("componentOf(%q) = %q, want %q", src, got, want)
		}
	}
}

func TestCounts(t *testing.T) {
	cvss := fnd(6, "pkg-3", "", correlate.VulnerableFixAvailable, correlate.RemediationUnknown)
	cvss.CVSSBaseScore = fp(9.8)
	r := run(
		fnd(1, "pkg-1", "critical", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
		fnd(1, "pkg-2", "critical", correlate.VulnerableFixAvailable, correlate.RemediationUnknown), // same CVE, other package
		fnd(2, "pkg-1", "high", correlate.VulnerableNoFix, correlate.RemediationUnknown),
		fnd(3, "pkg-1", "medium", correlate.Unknown, correlate.RemediationUnknown), // UNKNOWN still counts
		fnd(4, "pkg-1", "low", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
		fnd(5, "pkg-1", "critical", correlate.NotExposed, correlate.RemediationUnknown),
		cvss,
	)
	if want := (Counts{Critical: 2, High: 1, Medium: 1}); r.Counts != want {
		t.Fatalf("counts %+v, want %+v", r.Counts, want)
	}
}

func TestUnavailable(t *testing.T) {
	f := fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown)
	for name, res := range map[string]correlate.Result{
		"example 5: total failure": {Assessable: false, Coverage: []correlate.CoverageGap{{Source: "osv", Reason: "unavailable, no usable cache"}, {Source: "oval", Reason: "unavailable, no usable cache"}}},
		"not assessable":           {Findings: []correlate.Finding{f}, Assessable: false, Freshness: freshOK()},
		"one coverage gap":         {Findings: []correlate.Finding{f}, Assessable: true, Freshness: freshOK(), Coverage: []correlate.CoverageGap{{Source: "oval", Reason: "unattributed true definition d"}}},
		"zero value":               {},
		"KEV finding with a gap":   {Findings: []correlate.Finding{kev(f)}, Assessable: true, Coverage: []correlate.CoverageGap{{Source: "osv", Reason: "malformed record"}}},
	} {
		t.Run(name, func(t *testing.T) {
			r := Score(res)
			if !r.Unavailable || r.Score != NoScore || r.Level != "" || r.Confidence != ConfidenceLow || r.Verdict != VerdictUnavailable {
				t.Fatalf("%+v", r)
			}
			if len(r.Gaps) != len(res.Coverage) {
				t.Errorf("gaps %v", r.Gaps)
			}
		})
	}
}

func TestConfidence(t *testing.T) {
	mk := func(n, unknown int, fresh []correlate.FeedFreshness) Result {
		var fs []correlate.Finding
		for i := 0; i < n; i++ {
			state := correlate.VulnerableFixAvailable
			if i < unknown {
				state = correlate.Unknown
			}
			fs = append(fs, fnd(i, fmt.Sprintf("pkg-%d", i), "low", state, correlate.RemediationUnknown))
		}
		return Score(correlate.Result{Findings: fs, Assessable: true, Freshness: fresh})
	}
	stale := []correlate.FeedFreshness{{Source: "osv", FetchedAt: "2026-11-10T00:00:00Z", Stale: true}, {Source: "oval", FetchedAt: "2026-11-19T00:00:00Z"}}
	for _, tc := range []struct {
		name  string
		r     Result
		want  string
		notes int
	}{
		{"all resolved, fresh", mk(10, 0, freshOK()), ConfidenceHigh, 0},
		{"exactly 90% resolved", mk(10, 1, freshOK()), ConfidenceHigh, 0},
		{"just under 90%", mk(100, 11, freshOK()), ConfidenceMedium, 1},
		{"exactly 70% resolved", mk(10, 3, freshOK()), ConfidenceMedium, 1},
		{"just under 70%", mk(100, 31, freshOK()), ConfidenceLow, 1},
		{"stale primary feed", mk(10, 0, stale), ConfidenceMedium, 1},
		{"low ratio wins over stale", mk(10, 5, stale), ConfidenceLow, 2},
		{"no freshness reported", mk(10, 0, nil), ConfidenceMedium, 2},
		{"zero findings, fresh feeds", mk(0, 0, freshOK()), ConfidenceHigh, 0},
		{"zero findings, stale feed", mk(0, 0, stale), ConfidenceMedium, 1},
		{"zero findings, unconfirmed coverage", mk(0, 0, nil), ConfidenceMedium, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.r.Confidence != tc.want || len(tc.r.Notes) != tc.notes {
				t.Fatalf("confidence %s notes %v, want %s with %d notes", tc.r.Confidence, tc.r.Notes, tc.want, tc.notes)
			}
		})
	}
	// Staleness never changes the numeric score.
	if a, b := mk(10, 0, freshOK()), mk(10, 0, stale); a.Score != b.Score {
		t.Errorf("staleness changed the score: %d vs %d", a.Score, b.Score)
	}
}

func TestDeterministicUnderReordering(t *testing.T) {
	var fs []correlate.Finding
	for i := 0; i < 60; i++ {
		prio := []string{"low", "medium", "high", "critical", ""}[i%5]
		state := []correlate.ExposureState{correlate.VulnerableFixAvailable, correlate.VulnerableNoFix, correlate.Unknown, correlate.NotExposed, correlate.Pending}[i%5]
		f := fnd(i%40, []string{"pkg-1", "linux", "linux-signed", "pkg-2"}[i%4], prio, state, correlate.RemediationNoVerifiedPath)
		if i%11 == 0 {
			f.KnownExploited = bp(true)
		}
		fs = append(fs, f)
	}
	want := run(fs...)
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 20; i++ {
		rng.Shuffle(len(fs), func(a, b int) { fs[a], fs[b] = fs[b], fs[a] })
		if got := run(fs...); !reflect.DeepEqual(got, want) {
			t.Fatalf("result depends on input order")
		}
	}
}

func TestLevelBoundaries(t *testing.T) {
	for score, want := range map[int]string{0: LevelLow, 24: LevelLow, 25: LevelModerate, 49: LevelModerate, 50: LevelHigh, 79: LevelHigh, 80: LevelCritical, 100: LevelCritical} {
		if got := LevelFor(score); got != want {
			t.Errorf("LevelFor(%d) = %s, want %s", score, got, want)
		}
	}
}

func TestActionsGroupPendingUpdates(t *testing.T) {
	var fs []correlate.Finding
	for i := 0; i < 40; i++ {
		f := fnd(i, "linux-signed", "high", correlate.VulnerableFixAvailable, correlate.RemediationNoVerifiedPath)
		f.FixedKernelABI = "0:6.8.0-149"
		f.Remediation.Detail = "kernel fix in ABI 0:6.8.0-149 or later; no published fixed version found for this host's enabled pockets"
		fs = append(fs, f)
	}
	fs = append(fs, fnd(100, "pkg-1", "low", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath))
	r := run(fs...)
	if len(r.Actions) != 2 {
		t.Fatalf("actions: %+v", r.Actions)
	}
	if a := r.Actions[0]; a.Component != "linux" || a.FixedKernelABI != "0:6.8.0-149" || a.CVEs != 40 || a.Findings != 40 || a.Status != string(correlate.RemediationNoVerifiedPath) {
		t.Errorf("kernel action: %+v", a)
	}
	if a := r.Actions[1]; a.FixedKernelABI != "" || a.FixedVersion != "" || a.CVEs != 1 {
		t.Errorf("no-fix action: %+v", a)
	}

	// Same ABI, different source fixed versions: separate actions, since a
	// fix must reach both.
	x := fnd(1, "linux-signed", "high", correlate.VulnerableFixAvailable, correlate.RemediationNoVerifiedPath)
	x.FixedKernelABI, x.FixedVersion = "0:6.8.0-149", "6.8.0-149.149"
	y := fnd(2, "linux-signed", "high", correlate.VulnerableFixAvailable, correlate.RemediationNoVerifiedPath)
	y.FixedKernelABI, y.FixedVersion = "0:6.8.0-149", "6.8.0-149.150"
	if acts := run(x, y).Actions; len(acts) != 2 || acts[0].FixedVersion == acts[1].FixedVersion {
		t.Errorf("actions with different fixed versions merged: %+v", acts)
	}

	// A finding without a CVE (unresolved kernel) is a finding, not a CVE.
	u := correlate.Finding{SourcePackage: "linux", Exposure: correlate.Unknown, Remediation: correlate.Remediation{Status: correlate.RemediationUnknown}}
	if acts := run(u).Actions; len(acts) != 1 || acts[0].CVEs != 0 || acts[0].Findings != 1 {
		t.Errorf("unresolved kernel action: %+v", acts)
	}
}

// TestShareCardAcceptsResults builds a share card from a score result at every
// level and when unavailable, taking the share card's own (shorter) verdict for
// the level, and checks the card validates. The scorer's terminal verdicts are
// its own and are no longer required to match the card's.
func TestShareCardAcceptsResults(t *testing.T) {
	results := []Result{
		run(many(12, false, "low", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT)...), // LOW
		run(fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT)),   // MODERATE
		run( // HIGH: two high fix-available in two packages
			fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
			fnd(2, "pkg-2", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
		),
		run(kev(fnd(1, "pkg-1", "low", correlate.VulnerableNoFix, correlate.RemediationUnknown))), // CRITICAL (KEV floor)
		Score(correlate.Result{}), // unavailable
	}
	seen := map[string]bool{}
	for _, r := range results {
		seen[r.Level] = true
		verdict, err := share.VerdictFor(r.Level, r.Unavailable)
		if err != nil {
			t.Fatalf("share verdict for level %q: %v", r.Level, err)
		}
		card := share.Card{Score: r.Score, Level: r.Level, Verdict: verdict, Confidence: r.Confidence, Unavailable: r.Unavailable, HFAIVersion: "dev",
			Counts: share.SeverityCounts{Critical: r.Counts.Critical, High: r.Counts.High, Medium: r.Counts.Medium}}
		if err := card.Validate(); err != nil {
			t.Errorf("share card rejects %+v: %v", r, err)
		}
	}
	// Level "" is the unavailable result.
	for _, level := range []string{LevelLow, LevelModerate, LevelHigh, LevelCritical, ""} {
		if !seen[level] {
			t.Errorf("no result produced level %q", level)
		}
	}
}

// denylist holds profanity and insults, including softened forms, plus the
// product name's masked spelling, which never appears inside output text.
var denylist = []string{"f#ck", "f*ck", "fuck", "fck", "sh*t", "sh#t", "shit", "crap", "damn", "bitch", "asshole", "idiot", "stupid", "dumb", "screwed"}

func TestOutputStringsPassDenylist(t *testing.T) {
	strs := []string{VerdictLow, VerdictModerate, VerdictHigh, VerdictCritical, VerdictUnavailable, LevelLow, LevelModerate, LevelHigh, LevelCritical, ConfidenceHigh, ConfidenceMedium, ConfidenceLow}
	f := kev(fnd(1, "pkg-1", "high", correlate.Unknown, correlate.RemediationNoVerifiedPath))
	for _, res := range []correlate.Result{
		{Findings: []correlate.Finding{f}, Assessable: true},
		{Findings: many(20, false, "", correlate.Unknown, correlate.RemediationUnknown), Assessable: true, Freshness: []correlate.FeedFreshness{{Source: "osv", FetchedAt: "2026-11-10T00:00:00Z", Stale: true}, {Source: "kev", Stale: true}}},
		{Assessable: false, Coverage: []correlate.CoverageGap{{Source: "osv", Reason: "unavailable, no usable cache"}}},
	} {
		r := Score(res)
		strs = append(strs, r.Verdict, r.Level, r.Confidence)
		strs = append(strs, r.Notes...)
		strs = append(strs, r.Gaps...)
		for _, c := range r.Explain.Contributions {
			strs = append(strs, c.BaseSource, c.Remediation, c.Exposure, c.Priority, c.Component)
		}
		for _, a := range r.Actions {
			strs = append(strs, a.Status, a.Component)
			strs = append(strs, a.Details...)
		}
	}
	// Remediation details authored by internal/correlate reach Action.Detail
	// verbatim; check the ones a real correlation run produces.
	inv := correlate.Result{Assessable: true, Freshness: freshOK()}
	for _, d := range []string{
		"not applicable: host is not exposed",
		"fix is gated behind Ubuntu Pro/ESM per OSV ecosystem",
		"remediation evidence not available; not verified on this host",
		"no fixed version published to verify against",
		"publication found; host candidate not verified",
		"fixed version published only in a pocket not enabled by default on this host",
		"no published fixed version found for this host's enabled pockets",
		"kernel unresolved; remediation not assessable",
	} {
		g := fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationNoVerifiedPath)
		g.Remediation.Detail = d
		inv.Findings = []correlate.Finding{g}
		for _, a := range Score(inv).Actions {
			strs = append(strs, a.Details...)
		}
	}
	for _, s := range strs {
		low := strings.ToLower(s)
		for _, bad := range denylist {
			if strings.Contains(low, bad) {
				t.Errorf("output %q contains denylisted %q", s, bad)
			}
		}
	}
}

// resolved_ratio counts every finding checked: an UNKNOWN reading that loses
// to a higher one for the same CVE still lowers confidence, and the kept
// contribution says it had an uncertain reading.
func TestRatioCountsEveryFinding(t *testing.T) {
	var fs []correlate.Finding
	for i := 1; i <= 4; i++ {
		resolved := fnd(i, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown)
		unknown := fnd(i, "pkg-1", "", correlate.Unknown, correlate.RemediationUnknown)
		unknown.InstalledVersion = "2.0-1"
		fs = append(fs, resolved, unknown)
	}
	r := run(fs...)
	if r.Checked != 8 || r.Resolved != 4 || r.Confidence != ConfidenceLow {
		t.Fatalf("checked %d resolved %d confidence %s", r.Checked, r.Resolved, r.Confidence)
	}
	c := r.Explain.Contributions[0]
	if c.Readings != 2 || !c.Uncertain || c.Exposure != string(correlate.VulnerableFixAvailable) {
		t.Fatalf("contribution: %+v", c)
	}
}

// Readings that tie on every grouping key but differ in priority give the
// same result in any input order.
func TestTieBreakIsOrderIndependent(t *testing.T) {
	a := kev(fnd(1, "pkg-1", "high", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath))
	b := kev(fnd(1, "pkg-1", "critical", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath))
	if x, y := run(a, b), run(b, a); !reflect.DeepEqual(x, y) {
		t.Fatalf("order changed the result:\n%+v\n%+v", x, y)
	}
}

func TestExplainUncertaintyFloorAndPartial(t *testing.T) {
	// A low-priority UNKNOWN shows the floor and the severity it replaced.
	c := run(fnd(1, "pkg-1", "low", correlate.Unknown, correlate.RemediationUnknown)).Explain.Contributions[0]
	if c.Base != 10 || c.BaseSource != "uncertainty floor" || c.SeverityBase != 5 {
		t.Fatalf("floor contribution: %+v", c)
	}
	// A high-priority UNKNOWN keeps its own severity.
	c = run(fnd(1, "pkg-1", "high", correlate.Unknown, correlate.RemediationUnknown)).Explain.Contributions[0]
	if c.Base != 35 || c.BaseSource != "priority" || c.SeverityBase != 0 {
		t.Fatalf("high unknown: %+v", c)
	}
	// The KEV floor names the confirmed reading even if an UNKNOWN reading of
	// the same CVE is the one kept.
	confirmed := kev(fnd(1, "pkg-1", "low", correlate.VulnerableNoFix, correlate.RemediationUnknown))
	unknown := kev(fnd(1, "pkg-1", "low", correlate.Unknown, correlate.RemediationUnknown))
	unknown.InstalledVersion = "2.0-1"
	e := run(confirmed, unknown).Explain
	if e.KEVFloor == nil || e.KEVFloor.Exposure != string(correlate.VulnerableNoFix) || e.Final != 85 {
		t.Fatalf("kev floor: %+v", e)
	}
	// Unavailable: the explanation is partial and has no final score.
	r := Score(correlate.Result{Findings: []correlate.Finding{confirmed}, Assessable: true, Coverage: []correlate.CoverageGap{{Source: "osv", Reason: "malformed record"}}})
	if !r.Explain.Partial || r.Explain.Final != NoScore || r.Explain.KEVFloor != nil {
		t.Fatalf("partial explain: %+v", r.Explain)
	}
	if r := Score(correlate.Result{}); !r.Explain.Partial || r.Explain.Final != NoScore {
		t.Fatalf("empty unavailable explain: %+v", r.Explain)
	}
}

func TestEdgeInputs(t *testing.T) {
	// CVSS below 0.1 is not a usable severity.
	f := fnd(1, "pkg-1", "", correlate.VulnerableFixAvailable, correlate.RemediationUnknown)
	f.CVSSBaseScore = fp(0.05)
	if b, src, _ := baseFor(f); b != 10 || src != "uncertainty floor" {
		t.Errorf("cvss 0.05: base %d (%s)", b, src)
	}
	// Primary feeds reported with an empty fetch time are not confirmed.
	r := Score(correlate.Result{Assessable: true, Freshness: []correlate.FeedFreshness{{Source: "osv"}, {Source: "oval"}}})
	if r.Confidence != ConfidenceMedium {
		t.Errorf("empty fetch time: confidence %s", r.Confidence)
	}
}

// Two readings of one CVE in one component with different remediation
// paths: one contribution to the score, both actions kept.
func TestActionsKeepEveryRemediationPath(t *testing.T) {
	apt := fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT)
	apt.FixedVersion = "1.0-2"
	nvp := fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationNoVerifiedPath)
	nvp.FixedVersion, nvp.InstalledVersion = "2.0-2", "2.0-1"
	r := run(apt, nvp)
	if len(r.Explain.Contributions) != 1 || len(r.Actions) != 2 {
		t.Fatalf("contributions %d actions %+v", len(r.Explain.Contributions), r.Actions)
	}
	// Same target with different details is one action.
	a := fnd(2, "pkg-2", "high", correlate.VulnerableFixAvailable, correlate.RemediationNoVerifiedPath)
	b := fnd(3, "pkg-2", "high", correlate.VulnerableFixAvailable, correlate.RemediationNoVerifiedPath)
	a.FixedVersion, b.FixedVersion = "3.0-2", "3.0-2"
	a.Remediation.Detail, b.Remediation.Detail = "publication found; host candidate not verified", "no published fixed version found for this host's enabled pockets"
	c := fnd(4, "pkg-2", "high", correlate.VulnerableFixAvailable, correlate.RemediationNoVerifiedPath)
	c.FixedVersion, c.Remediation.Detail = "3.0-2", a.Remediation.Detail // duplicate detail
	acts := run(c, b, a).Actions
	want := []string{"no published fixed version found for this host's enabled pockets", "publication found; host candidate not verified"}
	if len(acts) != 1 || acts[0].CVEs != 3 || !reflect.DeepEqual(acts[0].Details, want) {
		t.Fatalf("same target split by detail, or details not deduplicated and sorted: %+v", acts)
	}
}

// Counts keep a CVE's highest tier even when another reading wins the points.
func TestCountsKeepHighestTier(t *testing.T) {
	high := kev(fnd(1, "pkg-1", "high", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath))
	crit := kev(fnd(1, "pkg-1", "critical", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath))
	high.InstalledVersion, crit.InstalledVersion = "1.0-1", "2.0-1"
	for _, order := range [][]correlate.Finding{{high, crit}, {crit, high}} {
		if c := run(order...).Counts; c != (Counts{Critical: 1}) {
			t.Fatalf("counts %+v, want one critical", c)
		}
	}
}

// An invalid CVSS (NaN) does not break the tie-break.
func TestTieBreakWithNaNCVSS(t *testing.T) {
	a := fnd(1, "pkg-1", "high", correlate.VulnerableNoFix, correlate.RemediationRequiresPro)
	b := fnd(1, "pkg-1", "high", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath)
	a.CVSSBaseScore, b.CVSSBaseScore = fp(math.NaN()), fp(math.NaN())
	x, y := run(a, b), run(b, a)
	if x.Explain.Contributions[0].Remediation != y.Explain.Contributions[0].Remediation {
		t.Fatalf("NaN CVSS made the result order dependent: %s vs %s", x.Explain.Contributions[0].Remediation, y.Explain.Contributions[0].Remediation)
	}
}

func TestExplainShowsCVSSUsed(t *testing.T) {
	f := fnd(1, "pkg-1", "", correlate.VulnerableFixAvailable, correlate.RemediationUnknown)
	f.CVSSBaseScore = fp(7.5)
	if c := run(f).Explain.Contributions[0]; c.BaseSource != "cvss" || c.CVSS == nil || *c.CVSS != 7.5 || c.Base != 35 {
		t.Fatalf("cvss contribution: %+v", c)
	}
	// Priority wins: the CVSS value is not shown as the source.
	f.Priority = "low"
	if c := run(f).Explain.Contributions[0]; c.CVSS != nil {
		t.Fatalf("priority contribution shows cvss: %+v", c)
	}
	// The floor replaced a low CVSS band: the value is kept with SeverityBase.
	g := fnd(2, "pkg-1", "", correlate.Unknown, correlate.RemediationUnknown)
	g.CVSSBaseScore = fp(2.0)
	if c := run(g).Explain.Contributions[0]; c.BaseSource != "uncertainty floor" || c.SeverityBase != 5 || c.CVSS == nil || *c.CVSS != 2.0 {
		t.Fatalf("floored cvss contribution: %+v", c)
	}
}

func TestNoFixFactor(t *testing.T) {
	for _, tc := range []struct {
		state correlate.ExposureState
		want  float64
	}{
		{correlate.VulnerableFixAvailable, 35},
		{correlate.VulnerableNoFix, 8.75},
		{correlate.VulnerableDeferred, 8.75},
		{correlate.IgnoredNoFix, 8.75},
		{correlate.Pending, 8.75},
		{correlate.Unknown, 35}, // never discounted
	} {
		c := run(fnd(1, "pkg-1", "high", tc.state, correlate.RemediationUnknown)).Explain.Contributions[0]
		if c.Points != tc.want {
			t.Errorf("%s: points %v, want %v", tc.state, c.Points, tc.want)
		}
	}
	// The factor applies before the cap: 55 x 2 x 1.15 x 0.25 = 31.625, not
	// 60 x 0.25.
	c := run(kev(fnd(1, "pkg-1", "critical", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath))).Explain.Contributions[0]
	if c.Points != 31.625 || c.Capped {
		t.Errorf("factor order: %+v", c)
	}
}

// One contribution per package: a second CVE in the same package does not
// add to the score, a CVE in another package does.
func TestOneContributionPerPackage(t *testing.T) {
	one := run(fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown))
	same := run(fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
		fnd(2, "pkg-1", "critical", correlate.VulnerableNoFix, correlate.RemediationUnknown)) // 13.75 < 35
	other := run(fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
		fnd(2, "pkg-2", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown))
	if one.Score != 35 || same.Score != 35 || other.Score != 60 {
		t.Fatalf("one %d same package %d other package %d; want 35 35 60", one.Score, same.Score, other.Score)
	}
	if len(same.Explain.Contributions) != 2 || same.Counts != (Counts{Critical: 1, High: 1}) {
		t.Fatalf("every CVE still listed and counted: %+v %+v", same.Explain.Contributions, same.Counts)
	}
	// The kernel's sources rank as one package.
	k := run(fnd(1, "linux", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
		fnd(2, "linux-signed", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown))
	if k.Score != 35 {
		t.Fatalf("kernel ranked as two packages: %d", k.Score)
	}
}

// The KEV floor applies even when the exploited finding is not the one that
// represents its package in the ranking.
func TestKEVFloorFromUnrankedFinding(t *testing.T) {
	fixable := fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown)
	exploited := kev(fnd(2, "pkg-1", "low", correlate.VulnerableNoFix, correlate.RemediationUnknown))
	r := run(fixable, exploited)
	if r.Explain.Raw != 35 || r.Score != 85 || r.Explain.KEVFloor == nil || r.Explain.KEVFloor.CVE != exploited.CVE {
		t.Fatalf("raw %d score %d floor %+v", r.Explain.Raw, r.Score, r.Explain.KEVFloor)
	}
	if len(r.Explain.Contributions) != 2 || r.Explain.Contributions[1].Ranked || r.Explain.Contributions[1].CVE != exploited.CVE {
		t.Fatalf("contributions: %+v", r.Explain.Contributions)
	}
}

// A representative without a CVE (unresolved kernel, UNKNOWN) is still
// referenced by rank from the other contributions of its package.
func TestRankedAsWithoutCVE(t *testing.T) {
	unresolved := correlate.Finding{SourcePackage: "linux", Exposure: correlate.Unknown, Remediation: correlate.Remediation{Status: correlate.RemediationUnknown}}
	r := run(unresolved, fnd(1, "linux-signed", "high", correlate.VulnerableNoFix, correlate.RemediationUnknown))
	c := r.Explain.Contributions
	if len(c) != 2 || !c[0].Ranked || c[0].CVE != "" || c[1].Ranked || c[1].RankedAs != "" || c[1].RankedAsRank != 1 {
		t.Fatalf("contributions: %+v", c)
	}
}

// The lowest severities with no fix still give a positive score.
func TestNoFixMinimumSeverityStaysPositive(t *testing.T) {
	for _, tc := range []struct {
		priority string
		points   float64
	}{{"low", 1.25}, {"negligible", 0.5}} {
		for _, st := range []correlate.ExposureState{correlate.VulnerableNoFix, correlate.VulnerableDeferred, correlate.IgnoredNoFix, correlate.Pending} {
			r := run(fnd(1, "pkg-1", tc.priority, st, correlate.RemediationUnknown))
			if r.Explain.Contributions[0].Points != tc.points || r.Score != 1 {
				t.Errorf("%s %s: points %v score %d, want %v and 1", tc.priority, st, r.Explain.Contributions[0].Points, r.Score, tc.points)
			}
		}
	}
}
