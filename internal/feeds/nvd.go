package feeds

import (
	"encoding/json"
	"fmt"
	"io"
)

// nvdResponse is the subset of the NVD API 2.0 response HFAI reads. NVD is
// used only for CVSS severity enrichment keyed by CVE ID; it is never used to
// decide Ubuntu affected/fixed status.
type nvdResponse struct {
	Vulnerabilities []struct {
		CVE struct {
			ID      string `json:"id"`
			Metrics struct {
				V31 []nvdMetric `json:"cvssMetricV31"`
				V30 []nvdMetric `json:"cvssMetricV30"`
				V2  []nvdMetric `json:"cvssMetricV2"`
			} `json:"metrics"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdMetric struct {
	CVSSData struct {
		BaseScore float64 `json:"baseScore"`
	} `json:"cvssData"`
}

// ParseNVD decodes an NVD API 2.0 response and returns the CVSS base score per
// CVE ID, preferring CVSS v3.1, then v3.0, then v2.
func ParseNVD(r io.Reader) (map[string]float64, error) {
	var resp nvdResponse
	if err := json.NewDecoder(r).Decode(&resp); err != nil {
		return nil, fmt.Errorf("feeds: decode NVD response: %w", err)
	}
	out := make(map[string]float64)
	for _, v := range resp.Vulnerabilities {
		if v.CVE.ID == "" {
			continue
		}
		if score, ok := bestCVSS(v.CVE.Metrics.V31, v.CVE.Metrics.V30, v.CVE.Metrics.V2); ok {
			out[v.CVE.ID] = score
		}
	}
	return out, nil
}

func bestCVSS(groups ...[]nvdMetric) (float64, bool) {
	for _, g := range groups {
		if len(g) > 0 {
			return g[0].CVSSData.BaseScore, true
		}
	}
	return 0, false
}
