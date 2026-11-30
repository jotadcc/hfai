package feeds

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strconv"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
)

// The Ubuntu CVE Tracker JSON API is DOCUMENTED by Canonical as a work in
// progress, subject to change, and NOT intended for production or automated
// use (https://people.canonical.com/~ubuntu-security/priority.html). HFAI
// therefore treats it only as a fail-soft cross-check for status nuance the
// OSV/OVAL bulk feeds don't carry, calls it sparingly and cache-first, and
// never lets it block or establish exposure on its own. TestTrackerGuidanceDocumented
// pins this guidance so a future change can't quietly promote the API to a
// primary dependency.
const trackerProductionGuidance = "Ubuntu CVE Tracker API is a work in progress, subject to change, and not intended for production or automated use; used only as a fail-soft cross-check"

// trackerList is one page of the cves.json list endpoint.
type trackerList struct {
	CVEs         []trackerCVE `json:"cves"`
	Offset       int          `json:"offset"`
	Limit        int          `json:"limit"`
	TotalResults int          `json:"total_results"`
}

// trackerCVE is the subset of a CVE record (list or detail) HFAI reads.
type trackerCVE struct {
	ID        string           `json:"id"`
	Priority  string           `json:"priority"`
	Published string           `json:"published"`
	CVSS3     *float64         `json:"cvss3"`
	Packages  []trackerPackage `json:"packages"`
}

type trackerPackage struct {
	Name     string          `json:"name"`
	Statuses []trackerStatus `json:"statuses"`
}

type trackerStatus struct {
	ReleaseCodename string `json:"release_codename"`
	Status          string `json:"status"`
	// Description holds the fixed-version string when Status implies a fix,
	// but can hold unrelated free text (e.g. a deferral date) for other
	// statuses — never parse it as a version without checking Status first.
	Description string `json:"description"`
	Pocket      string `json:"pocket"`
	Component   string `json:"component"`
}

// parseTrackerList decodes one list page.
func parseTrackerList(r io.Reader) (trackerList, error) {
	var l trackerList
	if err := json.NewDecoder(r).Decode(&l); err != nil {
		return trackerList{}, fmt.Errorf("feeds: decode CVE Tracker list: %w", err)
	}
	if l.CVEs == nil || l.Limit <= 0 {
		return trackerList{}, fmt.Errorf("feeds: unrecognized CVE Tracker list")
	}
	for _, cve := range l.CVEs {
		if cve.ID == "" {
			return trackerList{}, fmt.Errorf("feeds: CVE Tracker list row missing id")
		}
	}
	return l, nil
}

// parseTrackerCVE decodes one CVE detail document.
func parseTrackerCVE(r io.Reader) (trackerCVE, error) {
	var c trackerCVE
	if err := json.NewDecoder(r).Decode(&c); err != nil {
		return trackerCVE{}, fmt.Errorf("feeds: decode CVE Tracker detail: %w", err)
	}
	if c.ID == "" || c.Packages == nil {
		return trackerCVE{}, fmt.Errorf("feeds: unrecognized CVE Tracker detail")
	}
	return c, nil
}

// advisoryFromTrackerCVE builds a cross-check advisory for the given source
// package on a release codename, if the CVE carries a status row for it.
func advisoriesFromTrackerCVE(c trackerCVE, sourcePackage, codename string) []correlate.Advisory {
	var out []correlate.Advisory
	for _, pkg := range c.Packages {
		if pkg.Name != sourcePackage {
			continue
		}
		for _, st := range pkg.Statuses {
			if st.ReleaseCodename != codename {
				continue
			}
			adv := correlate.Advisory{
				CVE:            c.ID,
				SourcePackage:  sourcePackage,
				Status:         st.Status,
				Source:         "cve-tracker",
				Priority:       c.Priority,
				DisclosureDate: nonEmptyPtr(c.Published),
				CVSSBaseScore:  c.CVSS3,
			}
			if st.Status == "released" {
				adv.FixedVersion = st.Description
			}
			out = append(out, adv)
		}
	}
	return out
}

// listPackageCVEs paginates the cves.json list endpoint for a source package,
// following ?limit=/?offset= until a page returns fewer rows than the limit,
// and returns the CVE IDs. It never reads only page one. This is a cache-first,
// low-volume cross-check; a failure is surfaced as an error for the caller to
// treat fail-soft, never as "no CVEs".
func (c *Client) listPackageCVEs(ctx context.Context, sourcePackage string, limit int) ([]string, error) {
	if limit <= 0 {
		limit = defaultTrackerLimit
	}
	var ids []string
	seen := make(map[string]bool)
	for offset := 0; ; offset += limit {
		u := fmt.Sprintf("%s/security/cves.json?package=%s&limit=%d&offset=%d",
			c.TrackerBaseURL, url.QueryEscape(sourcePackage), limit, offset)
		res, err := c.fetch(ctx, fetchSpec{
			source: "cve-tracker",
			name:   "list-" + sanitizeName(sourcePackage) + "-" + strconv.Itoa(offset),
			url:    u,
			schema: schemaCVETracker,
			validate: func(b []byte) error {
				_, perr := parseTrackerList(bytesReader(b))
				return perr
			},
		})
		if err != nil {
			return nil, fmt.Errorf("feeds: CVE Tracker list for %q: %w", sourcePackage, err)
		}
		page, err := parseTrackerList(bytesReader(res.Data))
		if err != nil {
			return nil, err
		}
		fresh := 0
		for _, cve := range page.CVEs {
			if seen[cve.ID] {
				continue
			}
			seen[cve.ID] = true
			ids = append(ids, cve.ID)
			fresh++
		}
		// A short page ends the listing. A full page with no new IDs cannot
		// establish completeness, even though stopping avoids an infinite loop.
		if len(page.CVEs) < limit {
			break
		}
		if fresh == 0 {
			return nil, &cache.ValidationError{Source: "cve-tracker", Err: fmt.Errorf("incomplete list for %q: full page at offset %d contains no new IDs", sourcePackage, offset)}
		}
	}
	return ids, nil
}
