package feeds

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/correlate"
)

// flattenTracker indexes every advisory ParseDebianTracker returned by CVE, so
// a test can assert one row without depending on map iteration order.
func flattenTracker(t *testing.T, byPkg map[string][]correlate.Advisory) map[string]correlate.Advisory {
	t.Helper()
	out := map[string]correlate.Advisory{}
	for _, advs := range byPkg {
		for _, a := range advs {
			if _, dup := out[a.CVE]; dup {
				t.Fatalf("duplicate advisory for %s", a.CVE)
			}
			out[a.CVE] = a
		}
	}
	return out
}

func hasAnnotation(a correlate.Advisory, want string) bool {
	for _, s := range a.Annotations {
		if s == want {
			return true
		}
	}
	return false
}

// TestParseDebianTrackerFixture maps every row of the real bookworm tracker
// excerpt and pins the §5.2 classification, §5.3 severity/unimportant flag and
// the independent end-of-life annotation (§5.2). The fixture is a trimmed, but
// otherwise verbatim, excerpt of the live tracker JSON (testdata README).
func TestParseDebianTrackerFixture(t *testing.T) {
	byPkg, err := ParseDebianTracker(bytes.NewReader(fixture(t, "feeds/debian/tracker-bookworm.json")), "bookworm", nil)
	if err != nil {
		t.Fatalf("parse tracker: %v", err)
	}
	adv := flattenTracker(t, byPkg)

	cases := []struct {
		cve           string
		status        string
		fixedVersion  string
		priority      string
		informational bool
		wantAnnots    []string
		// wantPublication is the §5.5 publication note; "" means none. A
		// not-affected (fixed "0") or open row must never carry one.
		wantPublication string
	}{
		// resolved + fixed_version "0" → not-affected, release-level verdict;
		// unimportant → informational + "debian: unimportant". fixed "0" is a
		// not-affected verdict, never a published fix (§5.5), so no note.
		{"CVE-2012-0833", "not-affected", "", "", true, []string{
			"release-level verdict (Debian tracker)", "debian: unimportant",
		}, ""},
		// resolved + fixed_version V → released V; "not yet assigned" → no
		// priority. bookworm publishes 2.3.1... ≥ the fixed version, so a note.
		{"CVE-2012-4450", "released", "1.2.11.15-1", "", false, nil, "fix published in bookworm 2.3.1+dfsg1-1+deb12u1"},
		// open + nodsa_reason postponed → deferred. An open row has no published
		// fix even though the repositories map lists suite versions (§5.5).
		{"CVE-2026-125742", "deferred", "", "", false, nil, ""},
		// open + nodsa_reason ignored → ignored.
		{"CVE-2026-130067", "ignored", "", "", false, nil, ""},
		// undetermined → needs-triage (classifies to UNKNOWN).
		{"CVE-2026-110875", "needs-triage", "", "", false, nil, ""},
		// open + urgency end-of-life → ignored, plus the out-of-support annotation.
		{"CVE-2023-44487", "ignored", "", "", false, []string{"debian: package out of security support"}, ""},
		// resolved + fixed_version "0" → not-affected (second unimportant row).
		{"CVE-2012-5582", "not-affected", "", "", true, []string{"release-level verdict (Debian tracker)"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.cve, func(t *testing.T) {
			a, ok := adv[tc.cve]
			if !ok {
				t.Fatalf("no advisory for %s", tc.cve)
			}
			if a.Status != tc.status || a.FixedVersion != tc.fixedVersion || a.Priority != tc.priority || a.Informational != tc.informational {
				t.Fatalf("%s = {status %q fixed %q priority %q info %v}, want {%q %q %q %v}",
					tc.cve, a.Status, a.FixedVersion, a.Priority, a.Informational, tc.status, tc.fixedVersion, tc.priority, tc.informational)
			}
			if a.Source != "debian-tracker" {
				t.Errorf("%s source = %q, want debian-tracker", tc.cve, a.Source)
			}
			for _, want := range tc.wantAnnots {
				if !hasAnnotation(a, want) {
					t.Errorf("%s missing annotation %q; have %v", tc.cve, want, a.Annotations)
				}
			}
			if a.PublicationNote != tc.wantPublication {
				t.Errorf("%s publication note = %q, want %q", tc.cve, a.PublicationNote, tc.wantPublication)
			}
			// The publication detail lives in PublicationNote, never as a free
			// annotation (review item 5).
			for _, ann := range a.Annotations {
				if strings.HasPrefix(ann, "fix published in ") {
					t.Errorf("%s: publication must not be an annotation: %q", tc.cve, ann)
				}
			}
		})
	}
}

// TestParseDebianTrackerSyntheticRows covers the §5.2 rows the real fixture does
// not carry and the §5.1 validation path: resolved-without-fix → released "",
// a plain open row → needed, an invalid status/urgency → debian-invalid, and a
// package+CVE present with no row for the host codename → needs-triage with the
// "no tracker row" annotation. The JSON is synthetic (labelled here), shaped
// exactly like the tracker.
func TestParseDebianTrackerSyntheticRows(t *testing.T) {
	// SYNTHETIC tracker document, codename bookworm.
	const doc = `{
	  "pkg-a": {"CVE-2030-0001": {"releases": {"bookworm": {"status": "resolved", "urgency": "low"}}}},
	  "pkg-b": {"CVE-2030-0002": {"releases": {"bookworm": {"status": "open", "urgency": "high"}}}},
	  "pkg-c": {"CVE-2030-0003": {"releases": {"bookworm": {"status": "bogus", "urgency": "low"}}}},
	  "pkg-d": {"CVE-2030-0004": {"releases": {"bookworm": {"status": "open", "urgency": "catastrophic"}}}},
	  "pkg-e": {"CVE-2030-0005": {"releases": {"trixie": {"status": "open", "urgency": "high"}}}}
	}`
	byPkg, err := ParseDebianTracker(strings.NewReader(doc), "bookworm", nil)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	adv := flattenTracker(t, byPkg)

	// resolved, no fixed_version → released "" (classify → UNKNOWN downstream).
	if a := adv["CVE-2030-0001"]; a.Status != "released" || a.FixedVersion != "" {
		t.Errorf("resolved-no-fix = {%q %q}, want {released \"\"}", a.Status, a.FixedVersion)
	}
	// open, no nodsa, not end-of-life → needed; high → priority high.
	if a := adv["CVE-2030-0002"]; a.Status != "needed" || a.Priority != "high" {
		t.Errorf("open = {%q priority %q}, want {needed high}", a.Status, a.Priority)
	}
	// invalid status → debian-invalid, raw value surfaced.
	if a := adv["CVE-2030-0003"]; a.Status != "debian-invalid" || !hasAnnotation(a, "debian: invalid tracker row (status=\"bogus\")") {
		t.Errorf("invalid status = {%q %v}, want debian-invalid with raw value", a.Status, a.Annotations)
	}
	// invalid urgency → debian-invalid (a bad urgency may not be masked).
	if a := adv["CVE-2030-0004"]; a.Status != "debian-invalid" || !hasAnnotation(a, "debian: invalid tracker row (urgency=\"catastrophic\")") {
		t.Errorf("invalid urgency = {%q %v}, want debian-invalid with raw value", a.Status, a.Annotations)
	}
	// package+CVE present but no bookworm row → needs-triage, fail closed.
	if a := adv["CVE-2030-0005"]; a.Status != "needs-triage" || !hasAnnotation(a, "no tracker row for bookworm") {
		t.Errorf("missing-codename = {%q %v}, want needs-triage with no-row annotation", a.Status, a.Annotations)
	}
}

// TestDebianTrackerPublicationEvidence pins the §5.5 / review-item-5 restriction
// that a publication note is only emitted for a resolved row, only from the host
// suite or <codename>-security, and only when the published version is at or
// above the valid fixed version — never for an open row, a wrong suite, a
// not-affected ("0") row, or a published version below the fix.
func TestDebianTrackerPublicationEvidence(t *testing.T) {
	// SYNTHETIC tracker document, codename bookworm.
	const doc = `{
	  "ok-security": {"CVE-3000-0001": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "1.0-1", "urgency": "medium",
	    "repositories": {"bookworm": "1.0-1", "bookworm-security": "1.0-1+deb12u1"}}}}},
	  "ok-suite": {"CVE-3000-0002": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "2.0-1", "urgency": "low",
	    "repositories": {"bookworm": "2.0-1"}}}}},
	  "open-row": {"CVE-3000-0003": {"releases": {"bookworm": {"status": "open", "urgency": "high",
	    "repositories": {"bookworm-security": "9.9-9"}}}}},
	  "wrong-suite": {"CVE-3000-0004": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "3.0-1", "urgency": "low",
	    "repositories": {"bookworm-backports": "3.0-1~bpo12+1", "trixie": "3.0-1"}}}}},
	  "below-fix": {"CVE-3000-0005": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "5.0-1", "urgency": "low",
	    "repositories": {"bookworm": "4.0-1"}}}}}
	}`
	adv := flattenTracker(t, mustParseTracker(t, doc, "bookworm"))

	for _, tc := range []struct{ cve, want string }{
		{"CVE-3000-0001", "fix published in bookworm-security 1.0-1+deb12u1"}, // -security preferred
		{"CVE-3000-0002", "fix published in bookworm 2.0-1"},                  // host suite only
		{"CVE-3000-0003", ""}, // open row, never published
		{"CVE-3000-0004", ""}, // backports / other release ignored
		{"CVE-3000-0005", ""}, // published below the fix
	} {
		if got := adv[tc.cve].PublicationNote; got != tc.want {
			t.Errorf("%s publication note = %q, want %q", tc.cve, got, tc.want)
		}
	}
}

func mustParseTracker(t *testing.T, doc, codename string) map[string][]correlate.Advisory {
	t.Helper()
	byPkg, err := ParseDebianTracker(strings.NewReader(doc), codename, nil)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return byPkg
}

// TestParseDebianTrackerWantedFilter confirms the memory-budget filter (§4):
// with a wanted set, packages outside it are skipped without being decoded, and
// an empty set keeps everything.
func TestParseDebianTrackerWantedFilter(t *testing.T) {
	raw := fixture(t, "feeds/debian/tracker-bookworm.json")
	only, err := ParseDebianTracker(bytes.NewReader(raw), "bookworm", map[string]bool{"dnsdist": true})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(only) != 1 || len(only["dnsdist"]) == 0 {
		t.Fatalf("wanted filter kept %v, want only dnsdist", trackerKeysOf(only))
	}
	all, err := ParseDebianTracker(bytes.NewReader(raw), "bookworm", nil)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(all) <= len(only) {
		t.Fatalf("empty wanted set kept %d packages, want every package", len(all))
	}
}

func trackerKeysOf(m map[string][]correlate.Advisory) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
