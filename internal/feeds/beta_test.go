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
	if _, err := advisoriesFromOSVReport(rec, "noble", report); err != nil {
		t.Fatal(err)
	}
	if len(report.Coverage) != 0 || report.Skipped["contradictory identifiers"] != 0 {
		t.Fatalf("a valid Pro record must not create a coverage gap: %+v", report)
	}
}

func decodeOSVRecordForTest(r interface{ Read([]byte) (int, error) }, rec *osvRecord) error {
	return json.NewDecoder(r).Decode(rec)
}
