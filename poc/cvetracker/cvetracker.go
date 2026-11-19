// Package cvetracker parses the Ubuntu CVE Tracker JSON fixtures
// (https://ubuntu.com/security/cves/<CVE-ID>.json) and resolves the status
// row for a given source package on a given release codename.
//
// Per docs/feasibility.md and docs/data-sources.md, this API is DOCUMENTED
// by Canonical as a work in progress, not intended for production or
// automated use, and should be treated as a cross-check/fallback for status
// nuance (ignored/pending/deferred/needs-triage) that the OSV/OVAL bulk
// sources don't carry — not as a primary dependency. This PoC only reads
// pre-saved fixtures and never calls the live API.
package cvetracker

import (
	"encoding/json"
	"fmt"
	"io"
)

// Status is one release's status row for a source package, as returned
// under packages[].statuses[].
type Status struct {
	ReleaseCodename string `json:"release_codename"`
	Status          string `json:"status"`
	// Description holds the fixed-version string when Status implies a fix
	// (e.g. "released"), but can hold unrelated free text for other
	// statuses (e.g. a deferral date for "deferred") — it must never be
	// parsed as a version without checking Status first.
	Description string `json:"description"`
	Pocket      string `json:"pocket"`
	Component   string `json:"component"`
}

// Package is one source package entry in a CVE's packages[] array.
type Package struct {
	Name     string   `json:"name"`
	Statuses []Status `json:"statuses"`
}

// CVE is the subset of the Ubuntu CVE Tracker detail JSON this PoC needs.
type CVE struct {
	ID       string    `json:"id"`
	Packages []Package `json:"packages"`
}

// Parse decodes one CVE detail JSON document.
func Parse(r io.Reader) (*CVE, error) {
	var cve CVE
	if err := json.NewDecoder(r).Decode(&cve); err != nil {
		return nil, fmt.Errorf("cvetracker: decode: %w", err)
	}
	return &cve, nil
}

// StatusFor returns the status row for sourcePackage on releaseCodename,
// if present. A CVE JSON document can list the same source package only
// once, with one status row per release codename.
func (c *CVE) StatusFor(sourcePackage, releaseCodename string) (Status, bool) {
	for _, pkg := range c.Packages {
		if pkg.Name != sourcePackage {
			continue
		}
		for _, st := range pkg.Statuses {
			if st.ReleaseCodename == releaseCodename {
				return st, true
			}
		}
	}
	return Status{}, false
}
