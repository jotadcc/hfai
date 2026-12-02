package render

// SYNTHETIC inputs, like the rest of the render tests.

import (
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/score"
)

// TestEndOfLifeNoticeAndFloor checks the terminal summary prints the
// release-level notice and the unsupported-release floor line for an
// end-of-life scan (docs/scoring.md §End-of-life releases).
func TestEndOfLifeNoticeAndFloor(t *testing.T) {
	fs := []correlate.Finding{fnd("CVE-SYNTHETIC-0001", "pkg-1", "low", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT, "")}
	fresh := []correlate.FeedFreshness{{Source: "osv", FetchedAt: "2026-11-19T00:00:00Z"}, {Source: "oval", FetchedAt: "2026-11-19T00:00:00Z"}}
	res := score.Score(correlate.Result{
		Findings: fs, Assessable: true, Freshness: fresh, EndOfLife: true,
		Notices: []string{"Unsupported release: security support ended on 2026-07-09; newer CVEs are not assessed"},
	})
	out := ansi.ReplaceAllString(render(t, res, fs, Options{Detailed: true, Width: 80, Now: now}), "")
	if !strings.Contains(out, "Notices") || !strings.Contains(out, "Unsupported release: security support ended on 2026-07-09") {
		t.Errorf("summary is missing the end-of-life notice:\n%s", out)
	}
	if !strings.Contains(out, "unsupported-release floor raises it to 25") {
		t.Errorf("summary is missing the end-of-life floor line:\n%s", out)
	}
	if res.Score != 25 || res.Level != score.LevelModerate {
		t.Errorf("end-of-life LOW should be floored to 25 MODERATE, got %d %s", res.Score, res.Level)
	}
}
