package correlate

import (
	"os/exec"
	"testing"
)

// TestClassifyStatusMapping covers the complete status→exposure table from
// docs/backlog.md #7 / docs/feasibility.md step 4, including the positive
// released comparisons and the rule that NOT_EXPOSED is restricted to exactly
// not-affected, DNE, and a valid released comparison with installed >= fixed.
func TestClassifyStatusMapping(t *testing.T) {
	cases := []struct {
		name       string
		status     string
		fixed      string
		installed  string
		wantState  ExposureState
		wantDetail string
	}{
		// not-affected / DNE
		{"not-affected", "not-affected", "", "1.0-1", NotExposed, DetailNotAffected},
		{"DNE", "DNE", "", "1.0-1", NotExposed, DetailDNE},

		// released comparisons
		{"released installed below fixed", "released", "3.6-7ubuntu4.6", "3.6-7ubuntu4.5", VulnerableFixAvailable, ""},
		{"released installed equal fixed", "released", "3.6-7ubuntu4.6", "3.6-7ubuntu4.6", NotExposed, DetailFixedInstalled},
		{"released installed above fixed", "released", "3.6-7ubuntu4.6", "3.6-7ubuntu4.7", NotExposed, DetailFixedInstalled},

		// the full remaining taxonomy
		{"needed", "needed", "", "1.0-1", VulnerableNoFix, ""},
		{"deferred", "deferred", "", "1.0-1", VulnerableDeferred, ""},
		{"ignored", "ignored", "", "1.0-1", IgnoredNoFix, ""},
		{"pending", "pending", "", "1.0-1", Pending, ""},
		{"needs-triage", "needs-triage", "", "1.0-1", Unknown, ""},

		// fail-closed cases
		{"unrecognized status", "something-canonical-invented-later", "", "1.0-1", Unknown, ""},
		{"released empty fixed", "released", "", "1.0-1", Unknown, ""},
		{"released unparsable fixed", "released", "not a version###", "1.0-1", Unknown, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := classify(c.status, c.fixed, c.installed)
			if got.state != c.wantState {
				t.Errorf("state = %q, want %q (reason: %s)", got.state, c.wantState, got.reason)
			}
			if got.detail != c.wantDetail {
				t.Errorf("detail = %q, want %q", got.detail, c.wantDetail)
			}
			if got.reason == "" {
				t.Error("reason should never be empty")
			}
		})
	}
}

// TestNoStatusWronglyNotExposed is the explicit negative test required by
// docs/backlog.md #7: every status other than the three permitted cases must
// never classify as NOT_EXPOSED nor map to the NOT_AFFECTED/FIXED summary
// labels, one case per taxonomy row.
func TestNoStatusWronglyNotExposed(t *testing.T) {
	// Each of these must stay exposed/unknown regardless of versions.
	statuses := []string{"needed", "deferred", "ignored", "pending", "needs-triage", "unrecognized-xyz"}
	for _, status := range statuses {
		t.Run(status, func(t *testing.T) {
			got := classify(status, "1.0-1", "1.0-1")
			if got.state == NotExposed {
				t.Fatalf("status %q classified as NOT_EXPOSED", status)
			}
			label := SummaryLabelFor(got.state, got.detail)
			if label == LabelNotAffected || label == LabelFixed {
				t.Fatalf("status %q mapped to summary label %q", status, label)
			}
		})
	}
}

// TestInvalidVersionsFailClosed covers strict Debian Policy §5.6.12 rejection
// and the 15-digit numeric-run overflow guard: anything go-deb-version
// over-accepts must fail closed to UNKNOWN, never NOT_EXPOSED.
func TestInvalidVersionsFailClosed(t *testing.T) {
	cases := []struct {
		name      string
		fixed     string
		installed string
	}{
		{"fixed underscore", "1.0_1-1", "1.0-1"},
		{"installed underscore", "1.0-1", "1.0_1-1"},
		{"fixed empty revision", "1-", "1.0-1"},
		{"installed leading non-digit", "1.0-1", "a1.0-1"},
		{"fixed 16-digit run", "1.9999999999999999", "1.0-1"},
		{
			// The blocker scenario from poc/classify: go-deb-version clips both
			// overflowing runs to the same machine int and calls them equal,
			// while dpkg says installed < fixed. Must be rejected, not silently
			// classified NOT_EXPOSED.
			name: "overflowing runs not silently equal", fixed: "1.999999999999999999999", installed: "1.99999999999999999999",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := classify("released", c.fixed, c.installed)
			if got.state != Unknown {
				t.Fatalf("state = %q, want UNKNOWN", got.state)
			}
		})
	}
}

// TestDebianEVREdgeCases exercises specific Debian EVR ordering rules via the
// classifier. Version pairs are synthetic, chosen to pin ordering semantics.
func TestDebianEVREdgeCases(t *testing.T) {
	cases := []struct {
		name      string
		fixed     string
		installed string
		wantState ExposureState
	}{
		{"epoch dominates upstream", "2.0", "1:1.0", NotExposed},
		{"tilde sorts below", "1.0", "1.0~rc1", VulnerableFixAvailable},
		{"ubuntu revision 4.3 below 4.6", "3.6-7ubuntu4.6", "3.6-7ubuntu4.3", VulnerableFixAvailable},
		{"backports suffix below", "1.0-1", "1.0-1~bpo12+1", VulnerableFixAvailable},
		{"binNMU above source", "2.3.2-2", "2.3.2-2+b1", NotExposed},
		{"non-lexicographic 4.10 above 4.9", "3.6-7ubuntu4.9", "3.6-7ubuntu4.10", NotExposed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := classify("released", c.fixed, c.installed); got.state != c.wantState {
				t.Errorf("state = %q, want %q", got.state, c.wantState)
			}
		})
	}
}

// TestSummaryLabelFor pins the pure view mapping from docs/architecture.md.
func TestSummaryLabelFor(t *testing.T) {
	cases := []struct {
		state  ExposureState
		detail string
		want   SummaryLabel
	}{
		{NotExposed, DetailNotAffected, LabelNotAffected},
		{NotExposed, DetailDNE, LabelNotAffected},
		{NotExposed, DetailFixedInstalled, LabelFixed},
		{VulnerableFixAvailable, "", LabelAffected},
		{VulnerableNoFix, "", LabelAffected},
		{VulnerableDeferred, "", LabelAffected},
		{IgnoredNoFix, "", LabelAffected},
		{Pending, "", LabelAffected},
		{Unknown, "", LabelUnknown},
	}
	for _, c := range cases {
		if got := SummaryLabelFor(c.state, c.detail); got != c.want {
			t.Errorf("SummaryLabelFor(%q, %q) = %q, want %q", c.state, c.detail, got, c.want)
		}
	}
}

// TestDebianCompareCrossCheck cross-checks the version comparison against the
// real dpkg --compare-versions binary (docs/backlog.md #7). Skips, with a
// stated reason, when dpkg is not on PATH.
func TestDebianCompareCrossCheck(t *testing.T) {
	dpkgPath, err := exec.LookPath("dpkg")
	if err != nil {
		t.Skip("dpkg binary not found on PATH; skipping version-comparison cross-check")
	}
	pairs := []struct{ a, op, b string }{
		{"1:1.0", "gt", "2.0"},
		{"1.0~rc1", "lt", "1.0"},
		{"3.6-7ubuntu4.3", "lt", "3.6-7ubuntu4.6"},
		{"1.0-1~bpo12+1", "lt", "1.0-1"},
		{"2.3.2-2+b1", "gt", "2.3.2-2"},
		{"3.6-7ubuntu4.10", "gt", "3.6-7ubuntu4.9"},
		{"3.6-7ubuntu4.6", "eq", "3.6-7ubuntu4.6"},
	}
	for _, p := range pairs {
		t.Run(p.a+"_"+p.op+"_"+p.b, func(t *testing.T) {
			if err := exec.Command(dpkgPath, "--compare-versions", p.a, p.op, p.b).Run(); err != nil {
				t.Fatalf("dpkg disagrees: %s %s %s: %v", p.a, p.op, p.b, err)
			}
			cmp, err := compareVersions(p.a, p.b)
			if err != nil {
				t.Fatalf("compareVersions(%q,%q): %v", p.a, p.b, err)
			}
			var ok bool
			switch p.op {
			case "gt":
				ok = cmp > 0
			case "lt":
				ok = cmp < 0
			case "eq":
				ok = cmp == 0
			}
			if !ok {
				t.Errorf("compareVersions disagrees with dpkg on %s %s %s (cmp=%d)", p.a, p.op, p.b, cmp)
			}
		})
	}
}

// TestValidateDebianVersion directly exercises the strict §5.6.12 validator.
func TestValidateDebianVersion(t *testing.T) {
	cases := []struct {
		name    string
		version string
		wantErr bool
	}{
		{"empty", "", true},
		{"underscore upstream", "1_0-1", true},
		{"underscore revision", "1.0-1_ubuntu1", true},
		{"empty revision", "1-", true},
		{"leading letter", "a1.0-1", true},
		{"16-digit run", "1.9999999999999999", true},
		{"15-digit run boundary", "1.999999999999999-1", false},
		{"epoch", "1:1.2.3-1", false},
		{"tilde", "1.0~rc1", false},
		{"non-lexicographic ubuntu rev", "3.6-7ubuntu4.10", false},
		{"binNMU", "2.3.2-2+b1", false},
		{"backports", "1.0-1~bpo12+1", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateDebianVersion(c.version)
			if c.wantErr != (err != nil) {
				t.Errorf("validateDebianVersion(%q) err=%v, wantErr=%v", c.version, err, c.wantErr)
			}
		})
	}
}

// SYNTHETIC intervals exercise multiple events and unsupported range semantics.
func TestOSVRangeIntervals(t *testing.T) {
	ranges := []OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "1.0"}, {"introduced": "2.0"}, {"fixed": "3.0"}}}}
	for _, tc := range []struct {
		version string
		want    ExposureState
	}{{"0.9", VulnerableFixAvailable}, {"1.5", NotExposed}, {"2.5", VulnerableFixAvailable}, {"3.0", NotExposed}, {"invalid_1", Unknown}} {
		if got := classifyOSVRanges(ranges, tc.version).state; got != tc.want {
			t.Errorf("%s: %s, want %s", tc.version, got, tc.want)
		}
	}
	ranges[0].Type = "GIT"
	if got := classifyOSVRanges(ranges, "1.5").state; got != Unknown {
		t.Fatalf("unsupported range: %s", got)
	}
}

// SYNTHETIC open range verifies that affected versions have no fix.
func TestOSVOpenRangeHasNoFix(t *testing.T) {
	ranges := []OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}}}}
	if got := classifyOSVRanges(ranges, "1.0").state; got != VulnerableNoFix {
		t.Fatalf("got %s", got)
	}
}
