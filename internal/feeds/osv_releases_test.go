package feeds

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/distro"
)

// TestOSVUnsupportedCodenameRejected confirms an unrecognized codename and a
// recognized-but-rejected one (Canonical no longer publishes usable data for
// it, see internal/distro) both fail the same way they did when this loader
// only recognized "noble": distro.OSVEcosystems alone is not enough to tell
// them apart from a genuinely supported release, since it still names the
// ecosystem a rejected release used to publish under (see osvEcosystems).
func TestOSVUnsupportedCodenameRejected(t *testing.T) {
	rel, found := distro.Lookup("ubuntu", "24.10", "oracular")
	if !found || !rel.Rejected {
		t.Fatal("registry drift: oracular must be recognized and rejected for this test to mean anything")
	}

	for _, codename := range []string{"sid", "oracular"} {
		t.Run(codename, func(t *testing.T) {
			if _, err := ParseOSVRecord(bytes.NewReader(osvCVERecordFor("UBUNTU-CVE-2026-1", "openssl", "Ubuntu:24.10", codename)), codename); err == nil || !strings.Contains(err.Error(), "unsupported OSV target release") {
				t.Fatalf("ParseOSVRecord(%q) error = %v, want unsupported-release error", codename, err)
			}
			archive := osvArchiveOf(t, osvCVERecordFor("UBUNTU-CVE-2026-1", "openssl", "Ubuntu:24.10", codename))
			if _, _, err := ParseOSVAllReport(bytes.NewReader(archive), codename); err == nil || !strings.Contains(err.Error(), "unsupported OSV target release") {
				t.Fatalf("ParseOSVAllReport(%q) error = %v, want unsupported-release error", codename, err)
			}
		})
	}
}

// TestOSVFixturesProduceAdvisoriesPerRelease confirms the real questing/
// resolute/stonking OSV records (hack/cut-fixtures/ubuntu-releases.py,
// testdata/feeds/ubuntu) are matched against the exact ecosystem strings
// internal/distro's registry lists for each release, not the noble literals
// this loader used to hard-code.
func TestOSVFixturesProduceAdvisoriesPerRelease(t *testing.T) {
	for _, tc := range []struct {
		codename, path, wantCVE, wantPkg, wantEco string
	}{
		{"questing", "feeds/ubuntu/questing/UBUNTU-CVE-2026-57964.json", "CVE-2026-57964", "spice-vdagent", "Ubuntu:25.10"},
		{"stonking", "feeds/ubuntu/stonking/UBUNTU-CVE-2026-62157.json", "CVE-2026-62157", "mongo-fdw", "Ubuntu:26.10"},
	} {
		t.Run(tc.codename, func(t *testing.T) {
			data := fixture(t, tc.path)
			advs, err := ParseOSVRecord(bytes.NewReader(data), tc.codename)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if len(advs) != 1 {
				t.Fatalf("advisories = %+v, want exactly 1", advs)
			}
			adv := advs[0]
			if adv.CVE != tc.wantCVE || adv.SourcePackage != tc.wantPkg || adv.Ecosystem != tc.wantEco {
				t.Fatalf("advisory = %+v, want CVE=%s pkg=%s eco=%s", adv, tc.wantCVE, tc.wantPkg, tc.wantEco)
			}
			if eco := distro.OSVEcosystems(tc.codename); len(eco) == 0 || eco[0] != tc.wantEco {
				t.Fatalf("registry drift: distro.OSVEcosystems(%q) = %v, test expects %q first", tc.codename, eco, tc.wantEco)
			}
		})
	}

	// resolute's real fixture (USN-8424-1.json) carries ecosystem
	// "Ubuntu:26.04:LTS" with an empty cves_map: a real record whose package
	// is correctly recognized under resolute's exact LTS ecosystem but maps no
	// CVE. It must produce zero advisories WITHOUT being treated as a skip or
	// coverage gap: the ecosystem matched, there is simply nothing to report.
	t.Run("resolute main ecosystem recognized, no CVE mapped", func(t *testing.T) {
		data := fixture(t, "feeds/ubuntu/resolute/USN-8424-1.json")
		archive := osvArchiveOf(t, data)
		advs, report, err := ParseOSVAllReport(bytes.NewReader(archive), "resolute")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if len(advs) != 0 {
			t.Fatalf("advisories = %+v, want none (record maps no CVE)", advs)
		}
		if len(report.Skipped) != 0 || len(report.Coverage) != 0 {
			t.Fatalf("report = %+v, want no skip/coverage entries: ecosystem must have matched cleanly", report)
		}
	})
}

// TestOSVMultiReleaseRecordExactEcosystemPerCodename uses a real multi-release
// OSV record (testdata/stage0/ubuntu-usn-osv/USN-9151-1.json, which carries a
// separate `affected` entry per release including noble, resolute and
// stonking) to confirm each release's loader keeps only the entry matching
// its own exact ecosystem: a noble entry is never matched while parsing for
// resolute, and a resolute entry is never matched while parsing for noble (or
// stonking), and so on. One real record stands in for every release pairing.
func TestOSVMultiReleaseRecordExactEcosystemPerCodename(t *testing.T) {
	data := fixture(t, "stage0/ubuntu-usn-osv/USN-9151-1.json")
	for _, tc := range []struct {
		codename, wantEco, wantFixed string
	}{
		{"noble", "Ubuntu:24.04:LTS", "3.6-7ubuntu4.6"},
		{"resolute", "Ubuntu:26.04:LTS", "3.11-1ubuntu2.26.04.1"},
		{"stonking", "Ubuntu:26.10", "3.11-1ubuntu2.26.10.1"},
	} {
		t.Run(tc.codename, func(t *testing.T) {
			archive := osvArchiveOf(t, data)
			advs, report, err := ParseOSVAllReport(bytes.NewReader(archive), tc.codename)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			got, ok := advs["needrestart"]
			if !ok || len(got) != 1 {
				t.Fatalf("advisories = %+v, want exactly one needrestart advisory", advs)
			}
			if got[0].CVE != "CVE-2026-124757" || got[0].Ecosystem != tc.wantEco || got[0].FixedVersion != tc.wantFixed {
				t.Fatalf("advisory = %+v, want ecosystem=%s fixed=%s", got[0], tc.wantEco, tc.wantFixed)
			}
			// Every other release's affected entry in this record (6 of the 7
			// total) must be rejected as a non-matching ecosystem, never folded
			// into this release's result.
			if report.Skipped["other ubuntu ecosystem"] != 6 {
				t.Fatalf("skipped[other ubuntu ecosystem] = %d, want 6: %+v", report.Skipped["other ubuntu ecosystem"], report)
			}
		})
	}
}

// TestOSVResoluteRecordNotMatchedUnderOtherReleases confirms resolute's real
// USN-8424-1.json (ecosystem "Ubuntu:26.04:LTS") is rejected as a non-matching
// ecosystem when parsed for a different release, rather than being folded in
// by a loose or prefix match.
func TestOSVResoluteRecordNotMatchedUnderOtherReleases(t *testing.T) {
	data := fixture(t, "feeds/ubuntu/resolute/USN-8424-1.json")
	for _, codename := range []string{"noble", "questing", "stonking"} {
		t.Run(codename, func(t *testing.T) {
			archive := osvArchiveOf(t, data)
			advs, report, err := ParseOSVAllReport(bytes.NewReader(archive), codename)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if len(advs) != 0 {
				t.Fatalf("advisories = %+v, want none: resolute's ecosystem must not match %s", advs, codename)
			}
			if report.Skipped["other ubuntu ecosystem"] != 1 {
				t.Fatalf("report = %+v, want exactly one \"other ubuntu ecosystem\" skip", report)
			}
		})
	}
}

// TestOSVBareEcosystemOddityNotMatchedForResolute uses resolute's real
// oddity-UBUNTU-CVE-2026-7246.json, which carries the bare "Ubuntu:26.04"
// ecosystem (no ":LTS" suffix) distro.OSVEcosystem's doc comment warns about:
// a handful of records under an LTS release's bare "X.Y" name that a loose or
// prefix ecosystem match would wrongly fold into the ":LTS" stream. The exact
// match in osvEcosystems/advisoriesFromOSVReport must reject it.
//
// The record is also withdrawn, and #43's withdrawn check runs before the
// per-affected ecosystem check and short-circuits first (a withdrawn record
// is retracted evidence, never package coverage, regardless of what ecosystem
// it names). To isolate the ecosystem-match assertion from that unrelated,
// already-covered path, the second case strips the "withdrawn" field from a
// decoded copy of the same real record.
func TestOSVBareEcosystemOddityNotMatchedForResolute(t *testing.T) {
	data := fixture(t, "feeds/ubuntu/resolute/oddity-UBUNTU-CVE-2026-7246.json")

	t.Run("as published (withdrawn)", func(t *testing.T) {
		archive := osvArchiveOf(t, data)
		advs, report, err := ParseOSVAllReport(bytes.NewReader(archive), "resolute")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if len(advs) != 0 {
			t.Fatalf("advisories = %+v, want none", advs)
		}
		if report.Skipped["withdrawn"] != 1 {
			t.Fatalf("report = %+v, want the withdrawal recorded", report)
		}
	})

	t.Run("withdrawal stripped, bare ecosystem still rejected", func(t *testing.T) {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		delete(fields, "withdrawn")
		live, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		archive := osvArchiveOf(t, live)
		advs, report, err := ParseOSVAllReport(bytes.NewReader(archive), "resolute")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if len(advs) != 0 {
			t.Fatalf("advisories = %+v, want none: bare \"Ubuntu:26.04\" must not match resolute", advs)
		}
		if report.Skipped["other ubuntu ecosystem"] != 1 {
			t.Fatalf("report = %+v, want the bare ecosystem rejected as \"other ubuntu ecosystem\"", report)
		}
	})
}

// TestOSVKeepFilterWorksForNonNobleRelease is the #43 keep-filter regression
// for a release beyond noble: scoping the retained advisories to an inventory
// must still drop non-installed packages and leave coverage/skipped reporting
// unchanged, exactly as TestParseOSVFilterRetainsWantedDropsOthers pins for
// noble.
func TestOSVKeepFilterWorksForNonNobleRelease(t *testing.T) {
	real := fixture(t, "feeds/ubuntu/stonking/UBUNTU-CVE-2026-62157.json")
	noise := osvCVERecordFor("UBUNTU-CVE-2026-9901", "zzz-unused", "Ubuntu:26.10", "stonking")
	archive := buildOSVArchive(t, map[string][]byte{
		"real.json":  real,
		"noise.json": noise,
	})

	keep := func(pkg string) bool { return pkg == "mongo-fdw" }
	got, report, err := ParseOSVAllReportFiltered(bytes.NewReader(archive), "stonking", keep)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["mongo-fdw"]; !ok {
		t.Fatalf("wanted package mongo-fdw must be retained: %v", keysOf(got))
	}
	if _, ok := got["zzz-unused"]; ok {
		t.Fatalf("non-wanted package zzz-unused must be dropped: %v", keysOf(got))
	}
	if len(got) != 1 {
		t.Fatalf("exactly the wanted package must survive: %v", keysOf(got))
	}

	_, fullReport, err := ParseOSVAllReport(bytes.NewReader(archive), "stonking")
	if err != nil {
		t.Fatal(err)
	}
	if report.Malformed != fullReport.Malformed {
		t.Fatalf("malformed count changed by filtering: filtered=%d full=%d", report.Malformed, fullReport.Malformed)
	}
	if len(report.Skipped) != len(fullReport.Skipped) {
		t.Fatalf("skipped differs under filtering:\n filtered=%+v\n full=%+v", report.Skipped, fullReport.Skipped)
	}
}

// TestBuildFeedSetQuestingBothPrimaryFeedsAvailable confirms 25.10 (questing)
// now fetches and matches both primary feeds end to end: OSV via the
// registry's exact ecosystems (this change) and OVAL (already proven by
// TestOVALFixturesParsePerRelease), alongside its end-of-standard-support
// notice. Before this change OSV rejected every non-noble codename, so a scan
// like this one always carried a blocking OSV gap; it does not now.
func TestBuildFeedSetQuestingBothPrimaryFeedsAvailable(t *testing.T) {
	rel, found := distro.Lookup("ubuntu", "25.10", "questing")
	if !found || rel.EndOfStandardSupport == "" {
		t.Fatal("registry drift: questing must carry an end-of-standard-support date for this test to mean anything")
	}

	osv := osvArchiveOf(t, fixture(t, "feeds/ubuntu/questing/UBUNTU-CVE-2026-57964.json"))
	oval := fixture(t, "feeds/ubuntu/questing/com.ubuntu.questing.cve.oval.xml.bz2")
	c := client(t, func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "osv") {
			return response(osv), nil
		}
		return response(oval), nil
	})
	c.OSVURL = "https://synthetic.invalid/osv"
	c.OVALBaseURL = "https://synthetic.invalid"

	fs := c.BuildFeedSet(context.Background(), BuildOptions{Codename: "questing", Release: rel})
	if !fs.OSV.Available || !fs.OVAL.Available {
		t.Fatalf("both primary feeds must be available: %+v %+v", fs.OSV, fs.OVAL)
	}
	if advs, ok := fs.Advisories["spice-vdagent"]; !ok || len(advs) != 1 || advs[0].Ecosystem != "Ubuntu:25.10" {
		t.Fatalf("OSV advisory must be matched under questing's exact ecosystem: %+v", fs.Advisories)
	}
	if !fs.EndOfLife {
		t.Fatalf("questing must still carry its end-of-standard-support notice: %+v", fs)
	}
}

// osvCVERecordFor builds a minimal synthetic OSV record for one source
// package under an arbitrary ecosystem/distro, generalizing osvCVERecord
// (which is noble-only) to the other registry releases.
func osvCVERecordFor(id, pkg, ecosystem, distroTag string) []byte {
	return []byte(`{
  "schema_version": "1.7.0",
  "id": "` + id + `",
  "published": "2026-01-01T00:00:00Z",
  "modified": "2026-01-01T00:00:00Z",
  "affected": [
    {
      "package": {"ecosystem": "` + ecosystem + `", "name": "` + pkg + `",
        "purl": "pkg:deb/ubuntu/` + pkg + `@1?arch=source&distro=` + distroTag + `"},
      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9-1"}]}]
    }
  ]
}`)
}
