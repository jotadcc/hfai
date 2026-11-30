package score

// Every Finding here is SYNTHETIC, like the rest of the score tests. These pin
// the four guarded cases of the Debian "unimportant" rule (design §5.3): the
// finding keeps its real exposure state but its weight changes only when that is
// safe.

import (
	"testing"

	"github.com/jotadcc/hfai/internal/correlate"
)

// informational marks a finding as a Debian "unimportant" reading.
func informational(f correlate.Finding) correlate.Finding { f.Informational = true; return f }

// TestUnimportantZeroWeight: a known affected finding, KEV checked and not
// listed, carries zero weight — no score, no rank slot. The same finding without
// the informational flag scores LOW, so the discount is what zeroed it.
func TestUnimportantZeroWeight(t *testing.T) {
	base := fnd(1, "pkg-1", "low", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT)

	scored := informational(base)
	scored.KnownExploited = bp(false) // KEV checked, not listed
	r := run(scored)
	if r.Score != 0 {
		t.Fatalf("zero-weight unimportant scored %d, want 0", r.Score)
	}
	// It must not occupy a rank slot or appear as a scored contribution.
	for _, c := range r.Explain.Contributions {
		if c.Ranked {
			t.Errorf("zero-weight unimportant took a rank slot: %+v", c)
		}
	}
	// Sanity: the identical finding without the flag is not zero.
	if plain := run(base); plain.Score == 0 {
		t.Fatalf("control finding scored 0; the test proves nothing")
	}
}

// TestUnimportantKEVListedNeverDiscounted: a KEV-listed unimportant finding is
// scored exactly like a normal KEV finding — the KEV floor applies and the
// informational flag changes nothing.
func TestUnimportantKEVListedNeverDiscounted(t *testing.T) {
	base := kev(fnd(1, "pkg-1", "low", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath))

	withFlag := run(informational(base))
	withoutFlag := run(base)
	if withFlag.Score != withoutFlag.Score || withFlag.Level != withoutFlag.Level {
		t.Fatalf("KEV-listed unimportant %d/%s != normal KEV %d/%s", withFlag.Score, withFlag.Level, withoutFlag.Score, withoutFlag.Level)
	}
	if withFlag.Explain.KEVFloor == nil {
		t.Errorf("KEV floor must still apply to a KEV-listed unimportant finding: %+v", withFlag.Explain)
	}
}

// TestUnimportantKEVUnavailableNegligible: when KEV was not checked (offline),
// an unimportant known-affected finding is scored negligible (base 2), never
// zero, so an unverifiable claim is not silently dropped.
func TestUnimportantKEVUnavailableNegligible(t *testing.T) {
	f := informational(fnd(1, "pkg-1", "high", correlate.VulnerableNoFix, correlate.RemediationNoVerifiedPath))
	f.KnownExploited = nil // KEV not checked
	r := run(f)
	if r.Score == 0 {
		t.Fatalf("KEV-unchecked unimportant scored 0, want a negligible non-zero score")
	}
	// The negligible base (2) must have replaced the high priority's base.
	var seen bool
	for _, c := range r.Explain.Contributions {
		if c.CVE == f.CVE {
			seen = true
			if c.Base != 2 {
				t.Errorf("KEV-unchecked unimportant base = %d, want 2 (negligible)", c.Base)
			}
		}
	}
	if !seen {
		t.Fatalf("no contribution for %s: %+v", f.CVE, r.Explain.Contributions)
	}
}

// TestUnimportantUnknownKeepsFloor: an UNKNOWN unimportant finding keeps the
// uncertainty floor — the §5.3 discount only applies to known affected states,
// so uncertainty is never zeroed.
func TestUnimportantUnknownKeepsFloor(t *testing.T) {
	f := informational(fnd(1, "pkg-1", "", correlate.Unknown, correlate.RemediationUnknown))
	f.KnownExploited = bp(false)
	withFlag := run(f)
	withoutFlag := run(fnd(1, "pkg-1", "", correlate.Unknown, correlate.RemediationUnknown))
	if withFlag.Score == 0 {
		t.Fatalf("UNKNOWN unimportant scored 0, want the uncertainty floor retained")
	}
	if withFlag.Score != withoutFlag.Score {
		t.Fatalf("UNKNOWN unimportant %d != plain UNKNOWN %d: the flag must not change an UNKNOWN", withFlag.Score, withoutFlag.Score)
	}
}
