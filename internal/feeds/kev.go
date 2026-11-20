package feeds

import (
	"encoding/json"
	"fmt"
	"io"
)

// kevCatalog is the subset of the CISA KEV catalog HFAI reads.
type kevCatalog struct {
	CatalogVersion  string `json:"catalogVersion"`
	Vulnerabilities []struct {
		CveID string `json:"cveID"`
	} `json:"vulnerabilities"`
}

// ParseKEV decodes the CISA Known Exploited Vulnerabilities catalog into a
// set of CVE IDs. A present key means "known exploited"; the caller treats a
// non-nil map with an absent key as "checked, not exploited".
func ParseKEV(r io.Reader) (map[string]bool, error) {
	var cat kevCatalog
	if err := json.NewDecoder(r).Decode(&cat); err != nil {
		return nil, fmt.Errorf("feeds: decode CISA KEV: %w", err)
	}
	out := make(map[string]bool, len(cat.Vulnerabilities))
	for _, v := range cat.Vulnerabilities {
		if v.CveID != "" {
			out[v.CveID] = true
		}
	}
	return out, nil
}
