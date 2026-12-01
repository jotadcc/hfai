package feeds

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/jotadcc/hfai/internal/correlate"
)

// The Debian OSV archive (design §4) is a second primary feed for every Debian
// release: it carries the DSA/DLA/DEBIAN-CVE ranges the correlation engine
// evaluates with the same classifyOSVRanges used for Canonical OSV. For
// bullseye it is the *only* Debian-published primary, because the tracker JSON
// has dropped that codename (design §6).
//
// It is read straight from the cache file through zip.NewReader on an
// os.File (io.ReaderAt), so the 85 MB archive is never loaded whole into
// memory: each entry is a small JSON record decoded one at a time, and records
// whose package is not installed are skipped before a full decode (design §4
// memory budget).

// Debian OSV endpoint. Only the combined Debian/all.zip is current; the
// per-release mirrors (Debian:11/all.zip, ...) are stale and must not be used
// (design §4).
const DefaultDebianOSVURL = "https://storage.googleapis.com/osv-vulnerabilities/Debian/all.zip"

// debianOSVRecord is the subset of the OSV schema the Debian export uses. CVE
// linkage is via the top-level "upstream" array (not "aliases"); per-CVE
// urgency, when present, lives on the DEBIAN-CVE record's
// ecosystem_specific.urgency.
type debianOSVRecord struct {
	ID        string              `json:"id"`
	Published string              `json:"published"`
	Modified  string              `json:"modified"`
	Upstream  []string            `json:"upstream"`
	Affected  []debianOSVAffected `json:"affected"`
}

type debianOSVAffected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
		Purl      string `json:"purl"`
	} `json:"package"`
	Ranges []struct {
		Type   string              `json:"type"`
		Events []map[string]string `json:"events"`
	} `json:"ranges"`
	EcosystemSpecific struct {
		Urgency string `json:"urgency"`
	} `json:"ecosystem_specific"`
}

// debianOSVNames is the minimal projection used to decide whether a record is
// worth a full decode: only the affected package names, so a record for a
// package the host does not have installed is skipped without materializing its
// ranges (design §4).
type debianOSVNames struct {
	Affected []struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
	} `json:"affected"`
}

// ParseDebianOSVZip reads the Debian OSV archive at path and returns advisories
// keyed by source package for ecosystem (the exact "Debian:<major>" string) and
// codename, restricted to the wanted source packages. A nil or empty wanted set
// keeps every package (used by small-fixture tests). The zip is read through an
// io.ReaderAt so it is never loaded whole into memory, and records are skipped
// by package name before a full decode.
func ParseDebianOSVZip(path, ecosystem, codename string, wanted map[string]bool) (map[string][]correlate.Advisory, OSVParseReport, error) {
	report := OSVParseReport{Skipped: make(map[string]int)}
	f, err := os.Open(path)
	if err != nil {
		return nil, report, fmt.Errorf("feeds: debian OSV: open cache file: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, report, fmt.Errorf("feeds: debian OSV: stat cache file: %w", err)
	}
	zr, err := zip.NewReader(f, fi.Size())
	if err != nil {
		return nil, report, fmt.Errorf("feeds: debian OSV: open zip: %w", err)
	}
	out := make(map[string][]correlate.Advisory)
	for _, ze := range zr.File {
		if ze.FileInfo().IsDir() || !strings.HasSuffix(ze.Name, ".json") {
			continue
		}
		if err := parseDebianOSVEntry(ze, ecosystem, codename, wanted, out, &report); err != nil {
			return nil, report, err
		}
	}
	return out, report, nil
}

// parseDebianOSVEntry decodes one zip entry into advisories, gating on the
// wanted set before a full decode.
func parseDebianOSVEntry(ze *zip.File, ecosystem, codename string, wanted map[string]bool, out map[string][]correlate.Advisory, report *OSVParseReport) error {
	rc, err := ze.Open()
	if err != nil {
		return fmt.Errorf("feeds: debian OSV: open %q: %w", ze.Name, err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return fmt.Errorf("feeds: debian OSV: read %q: %w", ze.Name, err)
	}
	// Skip a record for packages the host does not have installed before the
	// full decode (design §4). A record whose minimal projection does not parse
	// is kept, so a malformed document still reaches the coverage-gap path below.
	if len(wanted) > 0 && !debianOSVRecordWanted(data, wanted) {
		return nil
	}
	var rec debianOSVRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		report.Malformed++
		report.Coverage = append(report.Coverage, correlate.CoverageGap{Source: "debian-osv", Reason: "malformed record " + ze.Name})
		return nil
	}
	for _, adv := range advisoriesFromDebianOSV(rec, ecosystem, codename, report) {
		if len(wanted) > 0 && !wanted[adv.SourcePackage] {
			continue
		}
		out[adv.SourcePackage] = append(out[adv.SourcePackage], adv)
	}
	return nil
}

// debianOSVRecordWanted reports whether any affected package in the record is
// in wanted, decoding only the package names. An unparsable projection returns
// true so the record still reaches the full decode (and its gap handling).
func debianOSVRecordWanted(data []byte, wanted map[string]bool) bool {
	var names debianOSVNames
	if err := json.Unmarshal(data, &names); err != nil {
		return true
	}
	for _, a := range names.Affected {
		if wanted[a.Package.Name] {
			return true
		}
	}
	return false
}

// ParseDebianOSVRecord parses a single Debian OSV JSON document (one record,
// not the archive) and returns its advisories for ecosystem and codename. Used
// for fixtures and tests.
func ParseDebianOSVRecord(r io.Reader, ecosystem, codename string) ([]correlate.Advisory, error) {
	var rec debianOSVRecord
	if err := json.NewDecoder(r).Decode(&rec); err != nil {
		return nil, fmt.Errorf("feeds: decode debian OSV record: %w", err)
	}
	report := OSVParseReport{Skipped: make(map[string]int)}
	return advisoriesFromDebianOSV(rec, ecosystem, codename, &report), nil
}

// advisoriesFromDebianOSV normalizes one Debian OSV record into advisories for
// the host ecosystem. Each affected entry whose ecosystem matches exactly (and
// whose distro= purl, when present, agrees with the codename) yields one
// advisory per linked CVE, carrying the full range data for classifyOSVRanges,
// the DSA/DLA id as an annotation, and the per-CVE urgency as priority /
// "unimportant" flag. Exposure is always decided by the ranges, never by the
// Status string (design §5.4), which is set only for display consistency.
func advisoriesFromDebianOSV(rec debianOSVRecord, ecosystem, codename string, report *OSVParseReport) []correlate.Advisory {
	cves := debianCVEsFromUpstream(rec.Upstream)
	if len(cves) == 0 {
		return nil
	}
	// Keep the DSA/DLA advisory id so the report can cite it; the DEBIAN-CVE id
	// is redundant with the CVE itself, so it is not annotated.
	advisoryID := ""
	if strings.HasPrefix(rec.ID, "DSA-") || strings.HasPrefix(rec.ID, "DLA-") {
		advisoryID = rec.ID
	}
	disclosure := debianOSVDisclosure(rec.Published)

	var out []correlate.Advisory
	for _, aff := range rec.Affected {
		if aff.Package.Ecosystem != ecosystem {
			if strings.HasPrefix(aff.Package.Ecosystem, "Debian:") {
				report.Skipped["other debian ecosystem"]++
			} else {
				report.Skipped["non-debian ecosystem"]++
			}
			continue
		}
		if d, ok := purlDistro(aff.Package.Purl); ok && d != codename {
			// The purl names a codename other than the host's: the two
			// identifiers contradict, so the entry cannot be trusted for this
			// release (same fail-closed handling as Canonical OSV).
			report.Skipped["contradictory identifiers"]++
			report.Coverage = append(report.Coverage, correlate.CoverageGap{Source: "debian-osv", Reason: "contradictory identifiers for " + aff.Package.Name})
			continue
		}
		ranges := make([]correlate.OSVRange, 0, len(aff.Ranges))
		var fixedEvents []string
		for _, r := range aff.Ranges {
			ranges = append(ranges, correlate.OSVRange{Type: r.Type, Events: r.Events})
			for _, event := range r.Events {
				if v := event["fixed"]; v != "" {
					fixedEvents = append(fixedEvents, v)
				}
			}
		}
		fixed := highestFixedVersion(fixedEvents)
		status := "released"
		if fixed == "" {
			status = "needed"
		}
		priority, informational := debianOSVUrgency(aff.EcosystemSpecific.Urgency)
		var annotations []string
		if advisoryID != "" {
			annotations = append(annotations, advisoryID)
		}
		if informational {
			annotations = append(annotations, "debian: unimportant")
		}
		for _, cve := range cves {
			out = append(out, correlate.Advisory{
				CVE:            cve,
				Ranges:         ranges,
				SourcePackage:  aff.Package.Name,
				Status:         status,
				FixedVersion:   fixed,
				Source:         "debian-osv",
				Priority:       priority,
				Informational:  informational,
				DisclosureDate: disclosure,
				Annotations:    append([]string(nil), annotations...),
			})
		}
	}
	return out
}

// debianCVEsFromUpstream extracts the distinct CVE ids a record links through
// its "upstream" array, normalizing a "DEBIAN-CVE-<id>" alias to its plain
// "CVE-<id>" form and deduplicating, so a DSA listing both forms yields one CVE.
func debianCVEsFromUpstream(upstream []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, u := range upstream {
		cve := u
		if strings.HasPrefix(u, "DEBIAN-CVE-") {
			cve = strings.TrimPrefix(u, "DEBIAN-")
		}
		if !strings.HasPrefix(cve, "CVE-") || seen[cve] {
			continue
		}
		seen[cve] = true
		out = append(out, cve)
	}
	return out
}

// debianOSVUrgency maps a Debian OSV ecosystem_specific.urgency (after
// stripping a trailing "*") to a Canonical-style priority and the "unimportant"
// informational flag (design §5.3). Debian has no "critical"; anything else
// (including "not yet assigned" and "end-of-life") leaves the priority empty so
// the NVD/CVSS fallback and uncertainty floor apply as usual.
func debianOSVUrgency(urgency string) (priority string, informational bool) {
	switch strings.TrimSuffix(strings.TrimSpace(urgency), "*") {
	case "high", "medium", "low":
		return strings.TrimSuffix(strings.TrimSpace(urgency), "*"), false
	case "unimportant":
		return "", true
	}
	return "", false
}

// debianOSVDisclosure returns the record's published date as a disclosure date,
// dropping the OSV zero value ("0001-01-01...") that DEBIAN-CVE records carry
// when no publication date is known.
func debianOSVDisclosure(published string) *string {
	if published == "" || strings.HasPrefix(published, "0001-01-01") {
		return nil
	}
	v := published
	return &v
}
