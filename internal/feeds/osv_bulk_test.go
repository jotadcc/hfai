package feeds

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/ulikunitz/xz"
)

func TestOSVBulkChannelsAndMalformed(t *testing.T) {
	var compressed bytes.Buffer
	x, err := xz.NewWriter(&compressed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(x)
	files, err := filepath.Glob("../../testdata/feeds/osv/bulk-records/*.json")
	if err != nil || len(files) != 6 {
		t.Fatalf("fixtures: %v %v", files, err)
	}
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := tw.WriteHeader(&tar.Header{Name: filepath.Base(name), Mode: 0600, Size: int64(len(b))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	// SYNTHETIC malformed record exercises incomplete coverage reporting.
	b := []byte(`{"affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"sample"}`)
	if err := tw.WriteHeader(&tar.Header{Name: "malformed.json", Mode: 0600, Size: int64(len(b))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := x.Close(); err != nil {
		t.Fatal(err)
	}
	adv, report, err := ParseOSVAllReport(&compressed, "noble")
	if err != nil {
		t.Fatal(err)
	}
	if len(adv) == 0 || report.Skipped["other ubuntu ecosystem"] == 0 || report.Malformed != 1 || len(report.Coverage) == 0 {
		t.Fatalf("advisories=%d report=%+v", len(adv), report)
	}
}

func TestOSVRealOpenRange(t *testing.T) {
	b, err := os.ReadFile("../../testdata/feeds/osv/bulk-records/UBUNTU-CVE-2011-4898.json")
	if err != nil {
		t.Fatal(err)
	}
	var rec osvRecord
	if err := decodeOSVRecordForTest(bytes.NewReader(b), &rec); err != nil {
		t.Fatal(err)
	}
	// This real record was later withdrawn by Canonical (a DISPUTED CVE). A
	// withdrawn record now correctly emits no advisory — that behaviour is
	// covered by TestBetaWithdrawnOSVRecordEmitsNoAdvisory. Clear the field
	// here so this test keeps exercising open-range parsing on a real record.
	rec.Withdrawn = ""
	adv, err := advisoriesFromOSV(rec, "noble")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range adv {
		if a.SourcePackage == "wordpress" && a.Ecosystem == "Ubuntu:24.04:LTS" {
			if a.CVE != "CVE-2011-4898" || a.Status != "needed" || a.FixedVersion != "" || len(a.Ranges) == 0 {
				t.Fatalf("advisory: %+v", a)
			}
			return
		}
	}
	t.Fatal("missing target advisory")
}
