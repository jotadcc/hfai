package feeds

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

// writeTemp writes b to a uniquely-named file in the test's temp dir and returns
// its path, so a parser that reads a cache file by name (ParseDebianOSVZip) can
// be driven from in-memory fixture bytes.
func writeTemp(t *testing.T, name string, b []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// debianOSVZip packs each record document as one JSON entry into the zip layout
// ParseDebianOSVZip reads (the Debian OSV archive is a zip of per-record JSON).
func debianOSVZip(t *testing.T, records ...[]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i, rec := range records {
		w, err := zw.Create("record-" + string(rune('a'+i)) + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(rec); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestParseDebianOSVRecordFixtures pins the per-record OSV normalization for the
// three real record shapes: a DSA (bookworm, fixed), a DLA (bullseye, fixed) and
// a DEBIAN-CVE (no advisory id). The DSA/DLA id is kept as an annotation, the
// highest fixed version becomes the range fix, and only the matching ecosystem
// survives (§4, §5.4).
func TestParseDebianOSVRecordFixtures(t *testing.T) {
	dsa, err := ParseDebianOSVRecord(bytes.NewReader(fixture(t, "feeds/debian/dsa-5951-1.json")), "Debian:12", "bookworm")
	if err != nil {
		t.Fatalf("DSA: %v", err)
	}
	if len(dsa) != 1 || dsa[0].CVE != "CVE-2025-5222" || dsa[0].SourcePackage != "icu" || dsa[0].Status != "released" || dsa[0].FixedVersion != "72.1-3+deb12u1" {
		t.Fatalf("DSA advisory = %+v", dsa)
	}
	if !hasAnnotation(dsa[0], "DSA-5951-1") {
		t.Errorf("DSA id not annotated: %v", dsa[0].Annotations)
	}

	dla, err := ParseDebianOSVRecord(bytes.NewReader(fixture(t, "feeds/debian/dla-4217-1.json")), "Debian:11", "bullseye")
	if err != nil {
		t.Fatalf("DLA: %v", err)
	}
	if len(dla) != 1 || dla[0].FixedVersion != "67.1-7+deb11u1" || !hasAnnotation(dla[0], "DLA-4217-1") {
		t.Fatalf("DLA advisory = %+v", dla)
	}

	// DEBIAN-CVE record: no advisory id annotation; the "0001-01-01" publish date
	// is dropped (nil disclosure).
	dcve, err := ParseDebianOSVRecord(bytes.NewReader(fixture(t, "feeds/debian/debian-cve-2022-45592.json")), "Debian:12", "bookworm")
	if err != nil {
		t.Fatalf("DEBIAN-CVE: %v", err)
	}
	if len(dcve) != 1 || dcve[0].CVE != "CVE-2022-45592" || dcve[0].Status != "needed" || dcve[0].FixedVersion != "" {
		t.Fatalf("DEBIAN-CVE advisory = %+v", dcve)
	}
	if dcve[0].DisclosureDate != nil {
		t.Errorf("zero publish date must drop disclosure, got %v", *dcve[0].DisclosureDate)
	}
	for _, a := range dcve {
		if len(a.Annotations) != 0 {
			t.Errorf("DEBIAN-CVE must carry no advisory-id annotation: %v", a.Annotations)
		}
	}
}

// TestParseDebianOSVEcosystemMatch confirms exact ecosystem matching: the
// multi-ecosystem DEBIAN-CVE record (Debian:12/13/14) yields exactly the one
// entry for the requested ecosystem, never a loose prefix match.
func TestParseDebianOSVEcosystemMatch(t *testing.T) {
	for _, tc := range []struct{ eco, codename, fixed string }{
		{"Debian:12", "bookworm", "72.1-3+deb12u1"},
		{"Debian:13", "trixie", "76.1-4"},
	} {
		advs, err := ParseDebianOSVRecord(bytes.NewReader(fixture(t, "feeds/debian/debian-cve-2025-5222.json")), tc.eco, tc.codename)
		if err != nil {
			t.Fatalf("%s: %v", tc.eco, err)
		}
		if len(advs) != 1 || advs[0].FixedVersion != tc.fixed {
			t.Fatalf("%s advisory = %+v, want one entry fixed %q", tc.eco, advs, tc.fixed)
		}
	}
}

// TestParseDebianOSVZipWanted drives the archive reader: a zip of real records
// is filtered to the wanted source packages before a full decode, and only the
// requested ecosystem survives.
func TestParseDebianOSVZipWanted(t *testing.T) {
	zipBytes := debianOSVZip(t,
		fixture(t, "feeds/debian/dsa-5951-1.json"),
		fixture(t, "feeds/debian/debian-cve-2022-45592.json"),
	)
	path := writeTemp(t, "debian-osv.zip", zipBytes)

	// Want only icu: hoteldruid's DEBIAN-CVE record must be skipped.
	out, report, err := ParseDebianOSVZip(path, "Debian:12", "bookworm", map[string]bool{"icu": true})
	if err != nil {
		t.Fatalf("parse zip: %v", err)
	}
	if len(out) != 1 || len(out["icu"]) != 1 {
		t.Fatalf("wanted filter kept %+v, want only icu", out)
	}
	if report.Malformed != 0 {
		t.Errorf("unexpected malformed records: %d", report.Malformed)
	}

	// Empty wanted set keeps every package.
	all, _, err := ParseDebianOSVZip(path, "Debian:12", "bookworm", nil)
	if err != nil {
		t.Fatalf("parse zip (all): %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("empty wanted set kept %d packages, want 2", len(all))
	}
}

// TestDebianOSVOverridesTrackerNotAffected is the §5.4 reconciliation rule: a
// tracker not-affected verdict does not clear a CVE for which the Debian OSV
// range places the installed version inside an affected interval. The more
// exposed reading wins and the disagreement is visible.
func TestDebianOSVOverridesTrackerNotAffected(t *testing.T) {
	const cve = "CVE-2030-9999"
	tracker := correlate.Advisory{
		CVE: cve, SourcePackage: "demo", Source: "debian-tracker",
		Status:       "not-affected",
		FixedVersion: "",
		Annotations:  []string{"release-level verdict (Debian tracker)"},
	}
	// OSV: installed 1.0 is below the fixed 2.0, i.e. inside the affected range.
	osv := correlate.Advisory{
		CVE: cve, SourcePackage: "demo", Source: "debian-osv",
		Status:       "released",
		FixedVersion: "2.0",
		Ranges:       []correlate.OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "2.0"}}}},
	}
	fs := correlate.FeedSet{
		Primary: []correlate.PrimarySource{
			{Name: "debian-tracker", Status: correlate.SourceStatus{Available: true}},
			{Name: "debian-osv", Status: correlate.SourceStatus{Available: true}},
		},
		Freshness:  []correlate.FeedFreshness{{Source: "debian-osv", FetchedAt: "2026-11-27T00:00:00Z"}},
		Advisories: map[string][]correlate.Advisory{"demo": {tracker, osv}},
	}
	inv := inventory.Inventory{
		Release:  system.OSRelease{VersionCodename: "bookworm"},
		Packages: []dpkg.ResolvedPackage{{BinaryPackage: "demo", BinaryVersion: "1.0", SourcePackage: "demo", SourceVersion: "1.0"}},
	}
	res := correlate.Correlate(inv, fs)
	var f correlate.Finding
	for i := range res.Findings {
		if res.Findings[i].CVE == cve {
			f = res.Findings[i]
		}
	}
	if f.CVE == "" {
		t.Fatalf("no finding for %s: %+v", cve, res.Findings)
	}
	if f.Exposure != correlate.VulnerableFixAvailable {
		t.Fatalf("exposure = %q, want VULNERABLE_FIX_AVAILABLE (OSV range overrides tracker not-affected)", f.Exposure)
	}
	wantConflict := "cross-source conflict, kept most conservative (debian-osv=VULNERABLE_FIX_AVAILABLE, debian-tracker=NOT_EXPOSED)"
	if !slices.Contains(f.Annotations, wantConflict) {
		t.Fatalf("missing disagreement annotation %q: %v", wantConflict, f.Annotations)
	}
}
