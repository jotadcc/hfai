package feeds

import (
	"strings"
	"testing"
)

func TestParseNVDSelected(t *testing.T) {
	// Synthetic records exercise selection and rejection without a network.
	const data = `{"vulnerabilities":[{"cve":{"id":"CVE-2025-0001","metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":6.1}},{"type":"Primary","cvssData":{"baseScore":7.5}}],"cvssMetricV40":[{"type":"Primary","cvssData":{"baseScore":9.0}}]}}},{"cve":{"id":"CVE-2025-0002","vulnStatus":"Rejected","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.0}}]}}},{"cve":{"id":"CVE-2025-0003","metrics":{"cvssMetricV40":[{"type":"Primary","cvssData":{"baseScore":8.0}}]}}}]}`
	got, err := ParseNVDSelected(strings.NewReader(data), map[string]bool{"CVE-2025-0001": true, "CVE-2025-0002": true, "CVE-2025-0003": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["CVE-2025-0001"] != (NVDSeverity{Score: 7.5, Version: "3.1", Type: "Primary"}) || got["CVE-2025-0003"].Version != "4.0" {
		t.Fatalf("unexpected results: %+v", got)
	}
	for _, invalid := range []string{data[:len(data)-1], data + ` {}`, `{"vulnerabilities":null}`, `{}`} {
		if _, err := ParseNVDSelected(strings.NewReader(invalid), nil); err == nil {
			t.Errorf("accepted invalid document %q", invalid)
		}
	}
}
