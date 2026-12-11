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
		ID           string `json:"id"`
		LastModified string `json:"lastModified"`
		Status       string `json:"vulnStatus"`
		Metrics      struct {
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
	out := make(map[string]NVDSeverity)
	err := parseNVDEach(r, func(id string, score NVDSeverity) error {
		if wanted == nil || wanted[id] {
			out[id] = score
		}
		return nil
	})
	return out, err
}

// parseNVDEach streams the scored, non-rejected vulnerabilities, emitting one
// (id, severity) per record that carries a usable CVSS base score.
func parseNVDEach(r io.Reader, emit func(string, NVDSeverity) error) error {
	return parseNVDRecords(r, func(id, status string, score NVDSeverity, hasScore bool) error {
		if status == "Rejected" || !hasScore {
			return nil
		}
		return emit(id, score)
	})
}

// parseNVDRecords streams the whole NVD document, calling emit once per record
// with a non-empty id: its vulnStatus, its best CVSS severity, and whether that
// severity is usable. Unlike parseNVDEach it surfaces Rejected records, which
// the modified/recent incremental feed needs so a now-rejected CVE can be
// dropped from the local index/overlay. Each vulnerability is decoded
// independently so memory does not grow with the size of the feed.
func parseNVDRecords(r io.Reader, emit func(id, status string, score NVDSeverity, hasScore bool) error) error {
	return parseNVDRecordsWithTime(r, func(id, status, _ string, score NVDSeverity, has bool) error { return emit(id, status, score, has) })
}

func parseNVDRecordsWithTime(r io.Reader, emit func(id, status, modified string, score NVDSeverity, hasScore bool) error) error {
	d := json.NewDecoder(r)
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return fmt.Errorf("feeds: invalid NVD object: %v", err)
	}
	found := false
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return fmt.Errorf("feeds: decode NVD key: %w", err)
		}
		if key != "vulnerabilities" {
			var discard json.RawMessage
			if err := d.Decode(&discard); err != nil {
				return fmt.Errorf("feeds: decode NVD field: %w", err)
			}
			continue
		}
		if found {
			return fmt.Errorf("feeds: duplicate NVD vulnerabilities")
		}
		found = true
		tok, err = d.Token()
		if err != nil || tok != json.Delim('[') {
			return fmt.Errorf("feeds: invalid NVD vulnerabilities array: %v", err)
		}
		for d.More() {
			var v nvdVulnerability
			if err := d.Decode(&v); err != nil {
				return fmt.Errorf("feeds: decode NVD vulnerability: %w", err)
			}
			if v.CVE.ID == "" {
				continue
			}
			m := v.CVE.Metrics
			score, ok := bestCVSS(m.V31, m.V30, m.V40, m.V2)
			if err := emit(v.CVE.ID, v.CVE.Status, v.CVE.LastModified, score, ok); err != nil {
				return err
			}
		}
		if _, err := d.Token(); err != nil {
			return fmt.Errorf("feeds: close NVD array: %w", err)
		}
	}
	if _, err := d.Token(); err != nil {
		return fmt.Errorf("feeds: close NVD object: %w", err)
	}
	if !found {
		return fmt.Errorf("feeds: missing NVD vulnerabilities")
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("feeds: trailing NVD data")
	}
	return nil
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
