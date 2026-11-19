package feeds

import (
	"archive/tar"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/ulikunitz/xz"
)

// osvRecord is the subset of the OSV schema (v1.7.0) HFAI reads from the
// Canonical USN/LSN/CVE export.
type osvRecord struct {
	ID        string        `json:"id"`
	Published string        `json:"published"`
	Modified  string        `json:"modified"`
	Upstream  []string      `json:"upstream"`
	Aliases   []string      `json:"aliases"`
	Affected  []osvAffected `json:"affected"`
}

type osvAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		Purl      string `json:"purl"`
	} `json:"package"`
	Ranges []struct {
		Type   string              `json:"type"`
		Events []map[string]string `json:"events"`
	} `json:"ranges"`
	EcosystemSpecific struct {
		Availability string `json:"availability"`
	} `json:"ecosystem_specific"`
	DatabaseSpecific struct {
		CvesMap struct {
			Ecosystem string `json:"ecosystem"`
			Cves      []struct {
				ID       string `json:"id"`
				Severity []struct {
					Type  string `json:"type"`
					Score string `json:"score"`
				} `json:"severity"`
			} `json:"cves"`
		} `json:"cves_map"`
	} `json:"database_specific"`
}

// ParseOSVAll decompresses the xz-compressed OSV tarball, walks every OSV
// JSON record in it, and returns the advisories that apply to the given
// release codename, keyed by source package. OSV only carries released
// fixes, so every advisory it yields has Status "released".
//
// It streams the tar entries one at a time and never holds the whole archive
// in memory.
func ParseOSVAll(r io.Reader, codename string) (map[string][]correlate.Advisory, error) {
	xr, err := xz.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("feeds: open OSV xz stream: %w", err)
	}
	tr := tar.NewReader(xr)
	out := make(map[string][]correlate.Advisory)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("feeds: read OSV tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || !strings.HasSuffix(hdr.Name, ".json") {
			continue
		}
		var rec osvRecord
		if err := json.NewDecoder(tr).Decode(&rec); err != nil {
			return nil, fmt.Errorf("feeds: decode OSV record %q: %w", hdr.Name, err)
		}
		advs, err := advisoriesFromOSV(rec, codename)
		if err != nil {
			return nil, err
		}
		for _, adv := range advs {
			out[adv.SourcePackage] = append(out[adv.SourcePackage], adv)
		}
	}
	return out, nil
}

// ParseOSVRecord parses a single OSV JSON document (one record, not the
// tarball) and returns its advisories for codename. Used for the per-record
// raw.githubusercontent.com endpoint and for fixtures.
func ParseOSVRecord(r io.Reader, codename string) ([]correlate.Advisory, error) {
	var rec osvRecord
	if err := json.NewDecoder(r).Decode(&rec); err != nil {
		return nil, fmt.Errorf("feeds: decode OSV record: %w", err)
	}
	return advisoriesFromOSV(rec, codename)
}

func advisoriesFromOSV(rec osvRecord, codename string) ([]correlate.Advisory, error) {
	var out []correlate.Advisory
	for _, aff := range rec.Affected {
		distro, hasDistro := purlDistro(aff.Package.Purl)
		eco := aff.Package.Ecosystem
		if codename != "noble" {
			return nil, fmt.Errorf("feeds: unsupported OSV target release %q", codename)
		}
		ecoMatch := eco == "Ubuntu:24.04:LTS" || eco == "Ubuntu:Pro:24.04:LTS"
		if !regexp.MustCompile(`^Ubuntu:(Pro:)?[0-9]+\.[0-9]+(:LTS)?$`).MatchString(eco) {
			return nil, fmt.Errorf("feeds: unsupported OSV ecosystem %q", eco)
		}
		if hasDistro && ecoMatch && ((strings.HasPrefix(distro, "esm-") && !strings.Contains(eco, ":Pro:")) || (distro == codename && strings.Contains(eco, ":Pro:"))) {
			return nil, fmt.Errorf("feeds: contradictory OSV release channels")
		}
		if hasDistro && ecoMatch && !distroMatchesCodename(distro, codename) {
			return nil, fmt.Errorf("feeds: contradictory OSV release identifiers")
		}
		if !ecoMatch {
			if hasDistro && distroMatchesCodename(distro, codename) {
				return nil, fmt.Errorf("feeds: unsupported OSV ecosystem %q", eco)
			}
			if !strings.HasPrefix(eco, "Ubuntu:") {
				return nil, fmt.Errorf("feeds: unsupported OSV ecosystem %q", eco)
			}
			continue
		}
		ranges := make([]correlate.OSVRange, 0, len(aff.Ranges))
		fixed := ""
		for _, r := range aff.Ranges {
			ranges = append(ranges, correlate.OSVRange{Type: r.Type, Events: r.Events})
			for _, event := range r.Events {
				if v := event["fixed"]; v != "" {
					fixed = v
				}
			}
		}
		disclosure := nonEmptyPtr(rec.Published)
		for _, cm := range aff.DatabaseSpecific.CvesMap.Cves {
			adv := correlate.Advisory{
				CVE:            cm.ID,
				Ranges:         ranges,
				SourcePackage:  aff.Package.Name,
				Status:         "released",
				FixedVersion:   fixed,
				Source:         "osv",
				Priority:       ubuntuSeverity(cm.Severity),
				Ecosystem:      aff.Package.Ecosystem,
				Availability:   aff.EcosystemSpecific.Availability,
				DisclosureDate: disclosure,
			}
			out = append(out, adv)
		}
	}
	return out, nil
}

// purlDistro extracts the distro= query parameter from an OSV package URL,
// e.g. "distro=noble" or "distro=esm-apps/jammy".
func purlDistro(purl string) (string, bool) {
	idx := strings.IndexByte(purl, '?')
	if idx < 0 {
		return "", false
	}
	for _, kv := range strings.Split(purl[idx+1:], "&") {
		if strings.HasPrefix(kv, "distro=") {
			return strings.TrimPrefix(kv, "distro="), true
		}
	}
	return "", false
}

// distroMatchesCodename matches the main-archive codename (e.g. "noble") and
// the ESM/Pro variants whose distro is "<channel>/<codename>" (e.g.
// "esm-apps/noble").
func distroMatchesCodename(distro, codename string) bool {
	return distro == codename || strings.HasSuffix(distro, "/"+codename)
}

// ubuntuSeverity returns the Canonical priority from an OSV severity list
// (type "Ubuntu" carries the priority word, e.g. "high").
func ubuntuSeverity(sev []struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}) string {
	for _, s := range sev {
		if s.Type == "Ubuntu" {
			return s.Score
		}
	}
	return ""
}

func nonEmptyPtr(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}
