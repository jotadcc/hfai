package feeds

import (
	"archive/tar"
	"bytes"
	"os"
	"testing"

	"github.com/ulikunitz/xz"
)

// Beta finding (arm64 host, F6): a canonical OSV record can carry a top-level
// "withdrawn" timestamp (OSV schema: the entry has been retracted and is no
// longer valid). HFAI used to ignore that field, so withdrawn records still
// produced advisories — on the beta host 175 exposed findings came only from
// withdrawn records. Example: UBUNTU-CVE-2024-6716 (tiff) was withdrawn
// 2025-07-08 and carries a bogus range {"fixed":"2024-08-16"}; it was reported
// as VULNERABLE_FIX_AVAILABLE even though the Ubuntu CVE tracker says tiff is
// not-affected in noble. The fixture is a trimmed public record.
//
// A withdrawn record must emit no advisory and must NOT open a coverage gap:
// Canonical explicitly retracted it, so its absence is intentional, not
// missing coverage. It is counted under report.Skipped["withdrawn"].
func TestBetaWithdrawnOSVRecordEmitsNoAdvisory(t *testing.T) {
	const fixture = "../../testdata/feeds/osv/beta/UBUNTU-CVE-2024-6716-withdrawn-noble-tiff.json"

	f, err := os.Open(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var rec osvRecord
	if err := decodeOSVRecordForTest(f, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Withdrawn == "" {
		t.Fatalf("fixture must carry a top-level withdrawn timestamp; got none")
	}

	report := &OSVParseReport{Skipped: map[string]int{}}
	advs, err := advisoriesFromOSVReport(rec, "noble", report)
	if err != nil {
		t.Fatal(err)
	}
	if len(advs) != 0 {
		t.Fatalf("a withdrawn record must emit no advisory: %+v", advs)
	}
	if len(report.Coverage) != 0 {
		t.Fatalf("a withdrawn record must not open a coverage gap: %+v", report.Coverage)
	}
	if report.Skipped["withdrawn"] != 1 {
		t.Fatalf("withdrawn record must be counted under Skipped[\"withdrawn\"]: %+v", report.Skipped)
	}

	// ParseOSVRecord (the per-record path) must agree: no advisory.
	rf, err := os.Open(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer rf.Close()
	parsed, err := ParseOSVRecord(rf, "noble")
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed) != 0 {
		t.Fatalf("ParseOSVRecord must return no advisory for a withdrawn record: %+v", parsed)
	}

	// Positive control: the same record with Withdrawn cleared still emits the
	// tiff advisory. This proves the record is otherwise valid and is dropped
	// because it is withdrawn — not because the parser rejected it for some
	// unrelated reason (ecosystem, purl, missing CVE id, etc.).
	control := rec
	control.Withdrawn = ""
	ctrlReport := &OSVParseReport{Skipped: map[string]int{}}
	ctrlAdvs, err := advisoriesFromOSVReport(control, "noble", ctrlReport)
	if err != nil {
		t.Fatal(err)
	}
	if len(ctrlAdvs) == 0 {
		t.Fatalf("control (withdrawn cleared) must emit the tiff advisory, got none")
	}
	foundTiff := false
	for _, a := range ctrlAdvs {
		if a.SourcePackage == "tiff" {
			foundTiff = true
		}
	}
	if !foundTiff {
		t.Fatalf("control (withdrawn cleared) must emit a tiff advisory: %+v", ctrlAdvs)
	}
}

// TestBetaWithdrawnTimestampMustParse covers the F6 follow-up (fail closed,
// AGENTS.md): a record is treated as withdrawn ONLY when its top-level
// "withdrawn" field parses as an RFC3339 timestamp. A non-empty but unparsable
// value (or a whitespace-only value) is NOT a reliable retraction, so the record
// must be kept and its advisories emitted — silently discarding it would hide
// exposure HFAI cannot positively resolve. A valid RFC3339Nano value still skips.
func TestBetaWithdrawnTimestampMustParse(t *testing.T) {
	const fixture = "../../testdata/feeds/osv/beta/UBUNTU-CVE-2024-6716-withdrawn-noble-tiff.json"

	loadBase := func(t *testing.T) osvRecord {
		t.Helper()
		f, err := os.Open(fixture)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		var rec osvRecord
		if err := decodeOSVRecordForTest(f, &rec); err != nil {
			t.Fatal(err)
		}
		return rec
	}

	// Malformed value: keeps the tiff advisory, counts under the "(kept)" key,
	// and must NOT count under "withdrawn".
	t.Run("malformed kept", func(t *testing.T) {
		rec := loadBase(t)
		rec.Withdrawn = "not-a-date"
		report := &OSVParseReport{Skipped: map[string]int{}}
		advs, err := advisoriesFromOSVReport(rec, "noble", report)
		if err != nil {
			t.Fatal(err)
		}
		foundTiff := false
		for _, a := range advs {
			if a.SourcePackage == "tiff" {
				foundTiff = true
			}
		}
		if !foundTiff {
			t.Fatalf("a record with an unparsable withdrawn value must be kept and emit the tiff advisory: %+v", advs)
		}
		if report.Skipped["withdrawn"] != 0 {
			t.Fatalf("an unparsable withdrawn value must not count as withdrawn: %+v", report.Skipped)
		}
		if report.Skipped["withdrawn timestamp unparsable (kept)"] != 1 {
			t.Fatalf("an unparsable withdrawn value must be tallied as kept: %+v", report.Skipped)
		}
		if len(report.Coverage) != 0 {
			t.Fatalf("a kept record must not open a coverage gap: %+v", report.Coverage)
		}
	})

	// Whitespace-only value: non-empty but not a strict RFC3339 timestamp, so the
	// record is KEPT and tallied under the "(kept)" key. The original string is
	// validated (no TrimSpace), so whitespace-only is not treated as empty.
	t.Run("whitespace kept", func(t *testing.T) {
		rec := loadBase(t)
		rec.Withdrawn = "  \t \n"
		report := &OSVParseReport{Skipped: map[string]int{}}
		advs, err := advisoriesFromOSVReport(rec, "noble", report)
		if err != nil {
			t.Fatal(err)
		}
		foundTiff := false
		for _, a := range advs {
			if a.SourcePackage == "tiff" {
				foundTiff = true
			}
		}
		if !foundTiff {
			t.Fatalf("a whitespace-only withdrawn value is not a strict timestamp; the tiff advisory must survive: %+v", advs)
		}
		if report.Skipped["withdrawn"] != 0 {
			t.Fatalf("a whitespace-only withdrawn value must not count as withdrawn: %+v", report.Skipped)
		}
		if report.Skipped["withdrawn timestamp unparsable (kept)"] != 1 {
			t.Fatalf("a whitespace-only withdrawn value must be tallied as kept: %+v", report.Skipped)
		}
	})

	// Padded-but-otherwise-valid values: a timestamp wrapped in whitespace is
	// non-empty and does not pass strict (anchored) validation, so the record is
	// KEPT rather than silently discarded. This is the MAJOR round-3 fix: trimming
	// first would have let these slip through and drop the tiff advisory. Drive
	// leading, trailing and both-sides padding end to end through
	// advisoriesFromOSVReport and prove the tiff advisory survives each time.
	for _, tc := range []struct {
		name      string
		withdrawn string
	}{
		{"leading padding", " 2025-07-08T10:47:05Z"},
		{"trailing padding", "2025-07-08T10:47:05Z "},
		{"both sides padding", " 2025-07-08T10:47:05Z "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := loadBase(t)
			rec.Withdrawn = tc.withdrawn
			report := &OSVParseReport{Skipped: map[string]int{}}
			advs, err := advisoriesFromOSVReport(rec, "noble", report)
			if err != nil {
				t.Fatal(err)
			}
			foundTiff := false
			for _, a := range advs {
				if a.SourcePackage == "tiff" {
					foundTiff = true
				}
			}
			if !foundTiff {
				t.Fatalf("a padded withdrawn value must keep the tiff advisory: %+v", advs)
			}
			if report.Skipped["withdrawn"] != 0 {
				t.Fatalf("a padded withdrawn value must not count as withdrawn: %+v", report.Skipped)
			}
			if report.Skipped["withdrawn timestamp unparsable (kept)"] != 1 {
				t.Fatalf("a padded withdrawn value must be tallied as kept: %+v", report.Skipped)
			}
			if len(report.Coverage) != 0 {
				t.Fatalf("a kept record must not open a coverage gap: %+v", report.Coverage)
			}
		})
	}

	// Valid RFC3339Nano value: genuinely withdrawn, so no advisory and counted
	// under "withdrawn".
	t.Run("valid rfc3339nano skipped", func(t *testing.T) {
		rec := loadBase(t)
		rec.Withdrawn = "2025-07-08T12:34:56.123456789Z"
		report := &OSVParseReport{Skipped: map[string]int{}}
		advs, err := advisoriesFromOSVReport(rec, "noble", report)
		if err != nil {
			t.Fatal(err)
		}
		if len(advs) != 0 {
			t.Fatalf("a record withdrawn with a valid RFC3339Nano timestamp must emit no advisory: %+v", advs)
		}
		if report.Skipped["withdrawn"] != 1 {
			t.Fatalf("a valid withdrawn timestamp must count under Skipped[\"withdrawn\"]: %+v", report.Skipped)
		}
		if len(report.Coverage) != 0 {
			t.Fatalf("a withdrawn record must not open a coverage gap: %+v", report.Coverage)
		}
	})
}

// TestBetaWithdrawnTimestampValidStrict is the round-2 follow-up: time.Parse is
// too lenient for a fail-closed check (it accepts a one-digit hour and
// out-of-range numeric offsets), so withdrawnTimestampValid now enforces the
// RFC3339 date-time grammar exactly plus semantic bounds. A value counts as a
// retraction only if it is strictly well-formed; anything malformed leaves the
// record live (kept), per AGENTS.md fail-closed.
func TestBetaWithdrawnTimestampValidStrict(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  bool
	}{
		// Valid RFC3339 date-times.
		{"basic utc", "2025-07-08T10:47:05Z", true},
		{"fractional utc", "2025-07-08T10:47:05.123456Z", true},
		{"positive offset", "2025-07-08T10:47:05+03:00", true},
		// RFC3339 permits lower-case 't'/'z'; accept them.
		{"lower t and z", "2025-07-08t10:47:05z", true},
		{"lower t upper z", "2025-07-08t10:47:05Z", true},

		// Invalid: syntax or semantic-bound violations. Each of these must leave
		// the record live rather than silently discard it.
		{"one digit hour", "2025-07-08T1:34:56Z", false},
		{"offset hour 24", "2025-07-08T10:47:05+24:00", false},
		{"offset minute 60", "2025-07-08T10:47:05+03:60", false},
		{"month 13", "2025-13-08T10:47:05Z", false},
		{"feb 30", "2025-02-30T10:47:05Z", false},
		{"space separator", "2025-07-08 10:47:05Z", false},
		{"no seconds", "2025-07-08T10:47Z", false},
		{"date only", "2025-07-08", false},
		{"not a date", "not-a-date", false},
		{"no offset", "2025-07-08T10:47:05", false},
		// Leap second: time.Parse rejects second value 60, so it is malformed and
		// the record is kept live (documented behaviour).
		{"leap second", "2025-07-08T10:47:60Z", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := withdrawnTimestampValid(tc.value); got != tc.want {
				t.Fatalf("withdrawnTimestampValid(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

// TestBetaWithdrawnLenientTimestampKeepsRecord drives a malformed-but-time.Parse-
// acceptable withdrawn value ("2025-07-08T1:34:56Z", a one-digit hour) end to end
// through advisoriesFromOSVReport and proves the tiff advisory is kept live and
// tallied under the "(kept)" key — not discarded as withdrawn.
func TestBetaWithdrawnLenientTimestampKeepsRecord(t *testing.T) {
	const fixture = "../../testdata/feeds/osv/beta/UBUNTU-CVE-2024-6716-withdrawn-noble-tiff.json"
	f, err := os.Open(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var rec osvRecord
	if err := decodeOSVRecordForTest(f, &rec); err != nil {
		t.Fatal(err)
	}

	rec.Withdrawn = "2025-07-08T1:34:56Z"
	report := &OSVParseReport{Skipped: map[string]int{}}
	advs, err := advisoriesFromOSVReport(rec, "noble", report)
	if err != nil {
		t.Fatal(err)
	}
	foundTiff := false
	for _, a := range advs {
		if a.SourcePackage == "tiff" {
			foundTiff = true
		}
	}
	if !foundTiff {
		t.Fatalf("a malformed (one-digit-hour) withdrawn value must keep the tiff advisory: %+v", advs)
	}
	if report.Skipped["withdrawn"] != 0 {
		t.Fatalf("a malformed withdrawn value must not count as withdrawn: %+v", report.Skipped)
	}
	if report.Skipped["withdrawn timestamp unparsable (kept)"] != 1 {
		t.Fatalf("a malformed withdrawn value must be tallied as kept: %+v", report.Skipped)
	}
	if len(report.Coverage) != 0 {
		t.Fatalf("a kept record must not open a coverage gap: %+v", report.Coverage)
	}
}

// TestBetaWithdrawnRecordUnsupportedCodenameErrors is the MINOR round-3 fix: the
// withdrawal check used to run before the unsupported-release (codename) check,
// so a withdrawn record returned (nil, nil) and ParseOSVRecord could "succeed"
// for a codename HFAI does not support. The codename is now validated first, so
// a withdrawn record and a live record both error on an unsupported codename —
// behaviour for unsupported codenames is identical regardless of withdrawal.
func TestBetaWithdrawnRecordUnsupportedCodenameErrors(t *testing.T) {
	const fixture = "../../testdata/feeds/osv/beta/UBUNTU-CVE-2024-6716-withdrawn-noble-tiff.json"
	f, err := os.Open(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var rec osvRecord
	if err := decodeOSVRecordForTest(f, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Withdrawn == "" {
		t.Fatalf("fixture must carry a top-level withdrawn timestamp; got none")
	}

	// Withdrawn record + unsupported codename: must error, not return (nil, nil).
	report := &OSVParseReport{Skipped: map[string]int{}}
	advs, err := advisoriesFromOSVReport(rec, "jammy", report)
	if err == nil {
		t.Fatalf("a withdrawn record with an unsupported codename must error, got advs=%+v", advs)
	}
	if report.Skipped["withdrawn"] != 0 {
		t.Fatalf("an unsupported codename must be rejected before the withdrawal tally: %+v", report.Skipped)
	}

	// A live (non-withdrawn) record errors the same way for the same codename.
	live := rec
	live.Withdrawn = ""
	if _, err := advisoriesFromOSVReport(live, "jammy", &OSVParseReport{Skipped: map[string]int{}}); err == nil {
		t.Fatalf("a live record with an unsupported codename must error too")
	}
}

// TestBetaWithdrawnOSVRecordSkippedInArchive drives the withdrawn record through
// the full tarball path (ParseOSVAllReport) alongside one non-withdrawn
// synthetic noble record, and asserts only the non-withdrawn one survives while
// the archive still passes osvUsable.
func TestBetaWithdrawnOSVRecordSkippedInArchive(t *testing.T) {
	withdrawn, err := os.ReadFile("../../testdata/feeds/osv/beta/UBUNTU-CVE-2024-6716-withdrawn-noble-tiff.json")
	if err != nil {
		t.Fatal(err)
	}

	// Synthetic, clearly-labeled non-withdrawn noble record (see CONTRIBUTING.md
	// §Data and fixtures: the SYNTHETIC id and package name mark it as invented).
	const synthetic = `{
  "schema_version": "1.7.0",
  "id": "UBUNTU-CVE-SYNTHETIC-1",
  "upstream": ["CVE-SYNTHETIC-1"],
  "published": "2026-11-26T00:00:00Z",
  "modified": "2026-11-26T00:00:00Z",
  "affected": [
    {
      "package": {
        "ecosystem": "Ubuntu:24.04:LTS",
        "name": "synthetic",
        "purl": "pkg:deb/ubuntu/synthetic@1.0-1?arch=source&distro=noble"
      },
      "ranges": [
        {
          "type": "ECOSYSTEM",
          "events": [
            {"introduced": "0"},
            {"fixed": "1.0-2"}
          ]
        }
      ]
    }
  ]
}`

	archive := buildOSVArchive(t, map[string][]byte{
		"osv/cve/2024/UBUNTU-CVE-2024-6716.json":   withdrawn,
		"osv/cve/2026/UBUNTU-CVE-SYNTHETIC-1.json": []byte(synthetic),
	})

	adv, report, err := ParseOSVAllReport(bytes.NewReader(archive), "noble")
	if err != nil {
		t.Fatal(err)
	}
	if report.Skipped["withdrawn"] != 1 {
		t.Fatalf("archive must count the withdrawn record once: %+v", report.Skipped)
	}
	if len(report.Coverage) != 0 {
		t.Fatalf("a withdrawn record must not open a coverage gap: %+v", report.Coverage)
	}
	if _, ok := adv["tiff"]; ok {
		t.Fatalf("withdrawn tiff record must not survive: %+v", adv["tiff"])
	}
	synAdvs, ok := adv["synthetic"]
	if !ok || len(synAdvs) == 0 {
		t.Fatalf("non-withdrawn synthetic record must survive: %+v", adv)
	}
	if synAdvs[0].CVE != "CVE-SYNTHETIC-1" {
		t.Fatalf("unexpected surviving advisory: %+v", synAdvs[0])
	}
	if len(adv) != 1 {
		t.Fatalf("only the non-withdrawn record must survive: %+v", adv)
	}
	if err := osvUsable(adv); err != nil {
		t.Fatalf("archive with a surviving advisory must remain usable: %v", err)
	}
}

// buildOSVArchive builds a tiny tar.xz with the given files, matching the
// osv-all.tar.xz layout ParseOSVAllReport consumes.
func buildOSVArchive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	xw, err := xz.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(xw)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     int64(len(data)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := xw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
