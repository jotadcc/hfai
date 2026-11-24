package feeds

import (
	"encoding/json"
	"os"
	"testing"
)

// Beta finding (amd64 host): a Livepatch notice for the main noble archive is
// published under the Pro ecosystem with purl distro=noble. The contradiction
// rule flagged it, which added a coverage gap and made the whole assessment
// unavailable. The fixture is a trimmed public record (versions list removed).
//
// An LSN notice must neither open a coverage gap nor emit any package-
// correlation advisory: a Livepatch status is never evidence a package is
// fixed or mitigated, so it must not be able to resolve a kernel CVE. That
// holds even when the record maps CVEs (second sub-case below).
func TestBetaLivepatchNoticeIsNotContradictory(t *testing.T) {
	b, err := os.Open("../../testdata/feeds/osv/beta/LSN-0113-1-noble-pro-minimal.json")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	var rec osvRecord
	if err := decodeOSVRecordForTest(b, &rec); err != nil {
		t.Fatal(err)
	}
	report := &OSVParseReport{Skipped: map[string]int{}}
	advs, err := advisoriesFromOSVReport(rec, "noble", report)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Coverage) != 0 || report.Skipped["contradictory identifiers"] != 0 {
		t.Fatalf("a Livepatch notice must not create a coverage gap or contradiction: %+v", report)
	}
	if len(advs) != 0 {
		t.Fatalf("a Livepatch notice must not emit advisories (it is not package coverage): %+v", advs)
	}

	// Even an LSN record that carries CVE mappings is not package coverage: it
	// must still emit no advisory, so it can never later be read as a fix or a
	// mitigation for the kernel CVE it live-patches.
	withCVEs := osvRecord{
		ID: "LSN-0113-1",
		Affected: []osvAffected{{
			Package: struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
				Purl      string `json:"purl"`
			}{Ecosystem: "Ubuntu:Pro:24.04:LTS", Name: "linux", Purl: "pkg:deb/ubuntu/linux@6.8.0-58.60?arch=source&distro=noble"},
			Ranges: []struct {
				Type   string              `json:"type"`
				Events []map[string]string `json:"events"`
			}{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "6.8.0-58.60"}}}},
		}},
	}
	withCVEs.Affected[0].DatabaseSpecific.CvesMap.Cves = []struct {
		ID       string `json:"id"`
		Severity []struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		} `json:"severity"`
	}{{ID: "CVE-2024-50047"}}
	report2 := &OSVParseReport{Skipped: map[string]int{}}
	advs2, err := advisoriesFromOSVReport(withCVEs, "noble", report2)
	if err != nil {
		t.Fatal(err)
	}
	if len(advs2) != 0 || len(report2.Coverage) != 0 || report2.Skipped["contradictory identifiers"] != 0 {
		t.Fatalf("an LSN record with CVE mappings must still emit no advisory and no gap: advs=%+v report=%+v", advs2, report2)
	}
}

func decodeOSVRecordForTest(r interface{ Read([]byte) (int, error) }, rec *osvRecord) error {
	return json.NewDecoder(r).Decode(rec)
}
