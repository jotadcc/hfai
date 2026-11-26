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
