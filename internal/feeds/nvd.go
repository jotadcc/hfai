package feeds

import (
	"encoding/json"
	"fmt"
	"io"
)

// NVDSeverity describes a published CVSS base score and its provenance.
type NVDSeverity struct {
	Score   float64
	Version string
	Type    string
}

type nvdMetric struct {
	Type     string `json:"type"`
	CVSSData struct {
		BaseScore *float64 `json:"baseScore"`
	} `json:"cvssData"`
}

type nvdVulnerability struct {
	CVE struct {
		ID      string `json:"id"`
		Status  string `json:"vulnStatus"`
		Metrics struct {
			V31 []nvdMetric `json:"cvssMetricV31"`
			V30 []nvdMetric `json:"cvssMetricV30"`
			V40 []nvdMetric `json:"cvssMetricV40"`
			V2  []nvdMetric `json:"cvssMetricV2"`
		} `json:"metrics"`
	} `json:"cve"`
}

// ParseNVDSelected parses the entire NVD document while retaining only wanted
// CVEs. A nil wanted set selects all CVEs. Each vulnerability is decoded
// independently, so memory does not grow with the size of the feed.
func ParseNVDSelected(r io.Reader, wanted map[string]bool) (map[string]NVDSeverity, error) {
	d := json.NewDecoder(r)
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("feeds: invalid NVD object: %v", err)
	}
	out := make(map[string]NVDSeverity)
	found := false
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return nil, fmt.Errorf("feeds: decode NVD key: %w", err)
		}
		if key != "vulnerabilities" {
			var discard json.RawMessage
			if err := d.Decode(&discard); err != nil {
				return nil, fmt.Errorf("feeds: decode NVD field: %w", err)
			}
			continue
		}
		if found {
			return nil, fmt.Errorf("feeds: duplicate NVD vulnerabilities")
		}
		found = true
		tok, err = d.Token()
		if err != nil || tok != json.Delim('[') {
			return nil, fmt.Errorf("feeds: invalid NVD vulnerabilities array: %v", err)
		}
		for d.More() {
			var v nvdVulnerability
			if err := d.Decode(&v); err != nil {
				return nil, fmt.Errorf("feeds: decode NVD vulnerability: %w", err)
			}
			if v.CVE.ID == "" || v.CVE.Status == "Rejected" || (wanted != nil && !wanted[v.CVE.ID]) {
				continue
			}
			m := v.CVE.Metrics
			if score, ok := bestCVSS(m.V31, m.V30, m.V40, m.V2); ok {
				out[v.CVE.ID] = score
			}
		}
		if _, err := d.Token(); err != nil {
			return nil, fmt.Errorf("feeds: close NVD array: %w", err)
		}
	}
	if _, err := d.Token(); err != nil {
		return nil, fmt.Errorf("feeds: close NVD object: %w", err)
	}
	if !found {
		return nil, fmt.Errorf("feeds: missing NVD vulnerabilities")
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("feeds: trailing NVD data")
	}
	return out, nil
}

// ParseNVD preserves the score-only interface used by the per-CVE API.
func ParseNVD(r io.Reader) (map[string]float64, error) {
	selected, err := ParseNVDSelected(r, nil)
	if err != nil {
		return nil, err
	}
	out := make(map[string]float64, len(selected))
	for id, s := range selected {
		out[id] = s.Score
	}
	return out, nil
}

func bestCVSS(groups ...[]nvdMetric) (NVDSeverity, bool) {
	versions := []string{"3.1", "3.0", "4.0", "2.0"}
	for i, group := range groups {
		for _, typ := range []string{"Primary", "Secondary", ""} {
			for _, metric := range group {
				if metric.Type == typ && metric.CVSSData.BaseScore != nil && *metric.CVSSData.BaseScore >= 0 && *metric.CVSSData.BaseScore <= 10 {
					version := ""
					if i < len(versions) {
						version = versions[i]
					}
					return NVDSeverity{Score: *metric.CVSSData.BaseScore, Version: version, Type: typ}, true
				}
			}
		}
	}
	return NVDSeverity{}, false
}
