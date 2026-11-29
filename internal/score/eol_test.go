package score

// Every Finding and Result here is SYNTHETIC, like the rest of the score
// tests. These pin the end-of-life MODERATE floor (docs/scoring.md
// §End-of-life releases).

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/correlate"
)

const eolNotice = "Unsupported release: security support ended on 2026-07-09; newer CVEs are not assessed"

// runEOL scores an assessable end-of-life scan: the registry marks the release
// past standard support, so the result carries the notice and EndOfLife flag.
func runEOL(findings ...correlate.Finding) Result {
	return Score(correlate.Result{
		Findings: findings, Assessable: true, Freshness: freshOK(),
		EndOfLife: true,
		Notices:   []string{eolNotice},
	})
}

// TestEndOfLifeFloor pins the MODERATE score floor for end-of-life releases: a
// computed LOW (or zero findings) is raised to MODERATE 25 and recorded in
// Explain.EOLFloor, while a score at or above the floor — MODERATE, HIGH or
// CRITICAL, including one the KEV floor already raised — is left exactly as
// computed. The notice always rides along.
func TestEndOfLifeFloor(t *testing.T) {
	// 35 + 24.5 = 59.5 -> 60 HIGH, and a KEV critical -> 85 CRITICAL; both are
	// well above the floor, so it must change nothing.
	highFindings := []correlate.Finding{
		fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
		fnd(1, "pkg-2", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown),
	}
	criticalFindings := []correlate.Finding{kev(fnd(1, "pkg-1", "critical", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath))}

	cases := []struct {
		name     string
		findings []correlate.Finding
		score    int
		level    string
		floored  bool // Explain.EOLFloor set
	}{
		{"zero findings -> MODERATE 25", nil, moderateFloor, LevelModerate, true},
		{"computed LOW -> MODERATE 25", []correlate.Finding{fnd(1, "pkg-1", "low", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT)}, moderateFloor, LevelModerate, true},
		{"computed exactly 25 unchanged", many(20, false, "low", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT), 25, LevelModerate, false},
		{"computed MODERATE 35 unchanged", []correlate.Finding{fnd(1, "pkg-1", "high", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT)}, 35, LevelModerate, false},
		{"computed HIGH unchanged", highFindings, 60, LevelHigh, false},
		{"computed CRITICAL unchanged", criticalFindings, 85, LevelCritical, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := runEOL(tc.findings...)
			if r.Score != tc.score || r.Level != tc.level || (r.Explain.EOLFloor != nil) != tc.floored || r.Unavailable {
				t.Fatalf("score %d level %s eol_floor %v unavailable %v; want %d %s floored=%v",
					r.Score, r.Level, r.Explain.EOLFloor != nil, r.Unavailable, tc.score, tc.level, tc.floored)
			}
			if r.Explain.EOLFloor != nil && r.Explain.EOLFloor.Floor != moderateFloor {
				t.Errorf("eol_floor %d, want %d", r.Explain.EOLFloor.Floor, moderateFloor)
			}
			if len(r.Notices) != 1 || !strings.Contains(r.Notices[0], "Unsupported release") || !r.EndOfLife {
				t.Errorf("notice/flag not carried through: notices %v end_of_life %v", r.Notices, r.EndOfLife)
			}
			if r.Explain.Final != r.Score {
				t.Errorf("explain final %d, score %d", r.Explain.Final, r.Score)
			}
			// A score above the floor must match the supported-release score
			// exactly: the floor changed nothing.
			if !tc.floored {
				if base := run(tc.findings...); base.Score != r.Score || base.Level != r.Level {
					t.Errorf("floor changed a %s score: eol %d vs supported %d", tc.level, r.Score, base.Score)
				}
			}
		})
	}
}

// TestEndOfLifeSupportedAndUnavailable: a supported release that computes LOW
// stays LOW (no floor), and an unavailable scan gets no floor even when the
// release is end-of-life, though the notice still rides along.
func TestEndOfLifeSupportedAndUnavailable(t *testing.T) {
	low := run(fnd(1, "pkg-1", "low", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT))
	if low.Score != 5 || low.Level != LevelLow || low.Explain.EOLFloor != nil {
		t.Fatalf("supported LOW: score %d level %s eol_floor %v, want 5 LOW nil", low.Score, low.Level, low.Explain.EOLFloor)
	}

	r := Score(correlate.Result{
		Assessable: false, EndOfLife: true,
		Notices:  []string{eolNotice},
		Coverage: []correlate.CoverageGap{{Source: "osv", Reason: "unavailable, no usable cache"}},
	})
	if !r.Unavailable || r.Score != NoScore || r.Explain.EOLFloor != nil || r.Explain.Final != NoScore {
		t.Fatalf("unavailable eol: unavailable %v score %d eol_floor %v final %d, want unavailable NoScore nil NoScore",
			r.Unavailable, r.Score, r.Explain.EOLFloor, r.Explain.Final)
	}
	if len(r.Notices) != 1 || !r.EndOfLife {
		t.Errorf("notice/flag must ride through an unavailable scan: notices %v end_of_life %v", r.Notices, r.EndOfLife)
	}
}

// TestEndOfLifeJSON confirms the notice and flag reach JSON output, and that a
// supported release emits neither (both are omitempty).
func TestEndOfLifeJSON(t *testing.T) {
	eol, err := json.Marshal(runEOL())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"notices"`, eolNotice, `"end_of_life":true`, `"eol_floor"`} {
		if !strings.Contains(string(eol), want) {
			t.Errorf("end-of-life JSON missing %q:\n%s", want, eol)
		}
	}

	supported, err := json.Marshal(run(fnd(1, "pkg-1", "low", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT)))
	if err != nil {
		t.Fatal(err)
	}
	for _, unwanted := range []string{`"notices"`, `"end_of_life"`, `"eol_floor"`} {
		if strings.Contains(string(supported), unwanted) {
			t.Errorf("supported-release JSON should omit %q:\n%s", unwanted, supported)
		}
	}
}
