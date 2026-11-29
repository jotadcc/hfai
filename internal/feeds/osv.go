package feeds

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/ulikunitz/xz"

	version "github.com/knqyf263/go-deb-version"
)

// osvRecord is the subset of the OSV schema (v1.7.0) HFAI reads from the
// Canonical USN/LSN/CVE export.
type osvRecord struct {
	ID        string        `json:"id"`
	Published string        `json:"published"`
	Modified  string        `json:"modified"`
	Withdrawn string        `json:"withdrawn"`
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

var osvPackageObject = regexp.MustCompile(`"package"\s*:\s*(\{[^{}]*\})`)

// osvFullParseHook, when non-nil, is called once at the start of every full
// OSV archive parse (ParseOSVAllReportFiltered). It is a test-only
// observability seam so a test can assert the archive is parsed once per scan:
// the cache Validate hook now uses the cheap, early-exiting osvArchiveUsable
// streaming check instead of a second full parse. It is nil in production and
// adds only a nil check there.
var osvFullParseHook func()

// OSVParseReport records entries that could not be used and coverage gaps.
type OSVParseReport struct {
	Skipped   map[string]int
	Malformed int
	Coverage  []correlate.CoverageGap
}

// ParseOSVAllReport parses the archive and returns its advisories alongside
// skipped-entry and coverage-gap reporting. It retains every advisory; see
// ParseOSVAllReportFiltered to scope the retained set to an inventory.
func ParseOSVAllReport(r io.Reader, codename string) (map[string][]correlate.Advisory, OSVParseReport, error) {
	return ParseOSVAllReportFiltered(r, codename, nil)
}

// ParseOSVAllReportFiltered is ParseOSVAllReport with an optional keep
// predicate: when keep is non-nil, only advisories whose (source-package) key
// satisfies keep are retained in the returned map. Dropping the rest is where
// almost all of the OSV archive's memory goes — a real host installs a few
// hundred source packages, while the Ubuntu export carries advisories for every
// one on the release.
//
// Filtering never changes coverage-gap or skipped-entry reporting: every record
// is still decoded and still run through advisoriesFromOSVReport, so malformed
// records and contradictory-identifier gaps are recorded exactly as with keep
// == nil, whether or not their package is kept. keep governs only which parsed
// advisories are stored, and the engine reads the map by the very keys
// correlate.WantedAdvisoryKeys builds keep from (installed source and binary
// packages, plus kernel aliases), so a kept-key advisory is never dropped and a
// dropped-key advisory is one the engine would never have looked up.
func ParseOSVAllReportFiltered(r io.Reader, codename string, keep func(string) bool) (map[string][]correlate.Advisory, OSVParseReport, error) {
	if osvFullParseHook != nil {
		osvFullParseHook()
	}
	report := OSVParseReport{Skipped: make(map[string]int)}
	if codename != "noble" {
		return nil, report, fmt.Errorf("feeds: unsupported OSV target release %q", codename)
	}
	xr, err := xz.NewReader(r)
	if err != nil {
		return nil, report, fmt.Errorf("feeds: open OSV xz stream: %w", err)
	}
	tr := tar.NewReader(xr)
	out := make(map[string][]correlate.Advisory)
	// One reusable buffer for every record's bytes. json.Unmarshal and the
	// malformed-record regex both copy what they keep, and each record is fully
	// processed (advisories appended, which copy their strings) before the next
	// overwrites it, so reuse is safe — it just turns a per-record allocation of
	// the whole ~13 GB of decompressed JSON into one growing buffer, which is
	// most of the parse's allocation churn and GC pressure.
	var buf bytes.Buffer
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, report, fmt.Errorf("feeds: read OSV tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || !strings.HasSuffix(hdr.Name, ".json") {
			continue
		}
		buf.Reset()
		if _, err := io.Copy(&buf, tr); err != nil {
			return nil, report, fmt.Errorf("feeds: read OSV record %q: %w", hdr.Name, err)
		}
		data := buf.Bytes()
		var rec osvRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			report.Malformed++
			// A malformed document cannot reliably establish its package coverage.
			reason := "malformed record " + hdr.Name
			for _, match := range osvPackageObject.FindAll(data, -1) {
				var pkg struct {
					Ecosystem string `json:"ecosystem"`
					Name      string `json:"name"`
				}
				var fields map[string]json.RawMessage
				if json.Unmarshal(match[bytes.IndexByte(match, '{'):], &fields) == nil {
					_ = json.Unmarshal(fields["ecosystem"], &pkg.Ecosystem)
					_ = json.Unmarshal(fields["name"], &pkg.Name)
					if (pkg.Ecosystem == "Ubuntu:24.04:LTS" || pkg.Ecosystem == "Ubuntu:Pro:24.04:LTS") && pkg.Name != "" {
						reason += " package " + pkg.Name
					}
				}
			}
			report.Coverage = append(report.Coverage, correlate.CoverageGap{Source: "osv", Reason: reason})
			continue
		}
		advs, err := advisoriesFromOSVReport(rec, codename, &report)
		if err != nil {
			return nil, report, err
		}
		for _, adv := range advs {
			if keep != nil && !keep(adv.SourcePackage) {
				continue
			}
			out[adv.SourcePackage] = append(out[adv.SourcePackage], adv)
		}
	}
	return out, report, nil
}

// osvArchiveUsable is a cheap Validate hook for the OSV feed: it streams the
// tar.xz and returns nil as soon as one record yields an advisory for codename,
// without building the full advisory map. The cache calls Validate on every
// read (fresh download and cached blob), so using the full ParseOSVAllReport
// here — as the loader once did — decoded and materialised the whole ~13 GB of
// JSON a second time per scan just to confirm the blob was usable. One usable
// advisory is a sufficient usability signal (osvUsable accepts any archive with
// at least one), so the early return keeps validation to a few records.
func osvArchiveUsable(r io.Reader, codename string) error {
	if codename != "noble" {
		return fmt.Errorf("feeds: unsupported OSV target release %q", codename)
	}
	xr, err := xz.NewReader(r)
	if err != nil {
		return fmt.Errorf("feeds: open OSV xz stream: %w", err)
	}
	tr := tar.NewReader(xr)
	discard := OSVParseReport{Skipped: map[string]int{}}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("feeds: read OSV tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || !strings.HasSuffix(hdr.Name, ".json") {
			continue
		}
		var rec osvRecord
		if err := json.NewDecoder(tr).Decode(&rec); err != nil {
			// A single malformed record does not make the archive unusable; the
			// full parse records it as a coverage gap at scan time.
			continue
		}
		advs, err := advisoriesFromOSVReport(rec, codename, &discard)
		if err != nil {
			return err
		}
		if len(advs) > 0 {
			return nil
		}
	}
	return errors.New("archive has no advisories for the target release")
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
	return advisoriesFromOSVReport(rec, codename, &OSVParseReport{Skipped: map[string]int{}})
}

func advisoriesFromOSVReport(rec osvRecord, codename string, report *OSVParseReport) ([]correlate.Advisory, error) {
	// Livepatch Security Notices (LSN-*) describe kernel live-patch module
	// coverage, not Ubuntu package fix availability. Their records are
	// published under the Pro ecosystem yet carry a plain distro=<codename>
	// purl, which the identifier cross-check below would otherwise read as a
	// contradiction and turn into a coverage gap (the amd64 beta recorded one
	// per LSN record, making the whole assessment unavailable). A Livepatch
	// status is never evidence that a package is fixed or mitigated, so no
	// package-correlation advisory is emitted from an LSN record even when it
	// maps CVEs: it is simply not package coverage and must not count as a gap
	// or a contradiction.
	if isLivepatchNotice(rec.ID) {
		report.Skipped["livepatch notice"]++
		return nil, nil
	}
	// Reject an unsupported target release before the withdrawal check below.
	// The per-affected loop used to be the only place this was validated, so a
	// withdrawn record returned early (nil, nil) and never reached it — letting
	// ParseOSVRecord succeed for a codename HFAI does not support. Validating up
	// front keeps the unsupported-codename behaviour identical whether or not the
	// record is withdrawn.
	if codename != "noble" {
		return nil, fmt.Errorf("feeds: unsupported OSV target release %q", codename)
	}
	// A withdrawn record (OSV schema top-level "withdrawn" timestamp) has been
	// retracted by Canonical: the entry is no longer valid, so it is not
	// evidence of exposure and must emit no advisory. Because the retraction is
	// an explicit statement — not missing or unparsable data — it is not a
	// coverage gap either, so no gap is recorded here.
	//
	// Fail closed (AGENTS.md): a record counts as withdrawn ONLY when the field,
	// exactly as it appears in the record, parses as a strict RFC3339 timestamp.
	// The ORIGINAL string is validated — it is deliberately NOT trimmed first, so
	// a padded value like " 2025-07-08T10:47:05Z " cannot slip through strict
	// validation and silently discard a record. Only the empty string means "not
	// withdrawn". Any non-empty value that is not a strict RFC3339 timestamp —
	// including a whitespace-only or padded value — is not a reliable retraction,
	// so discarding the record would silently hide exposure HFAI cannot positively
	// resolve. Such a record is therefore KEPT and processed as live (its
	// advisories are emitted as usual); it is tallied under report.Skipped with the
	// explicit "withdrawn timestamp unparsable (kept)" key — reusing the existing
	// map is the least intrusive counter, and the "(kept)" suffix marks that the
	// record was not skipped. It is not a coverage gap: the live record still
	// establishes its own package coverage.
	if rec.Withdrawn != "" {
		if withdrawnTimestampValid(rec.Withdrawn) {
			report.Skipped["withdrawn"]++
			return nil, nil
		}
		report.Skipped["withdrawn timestamp unparsable (kept)"]++
	}
	var out []correlate.Advisory
	for _, aff := range rec.Affected {
		distro, hasDistro := purlDistro(aff.Package.Purl)
		eco := aff.Package.Ecosystem
		ecoMatch := eco == "Ubuntu:24.04:LTS" || eco == "Ubuntu:Pro:24.04:LTS"
		if !ecoMatch {
			reason := "non-ubuntu ecosystem"
			if strings.HasPrefix(eco, "Ubuntu:") {
				reason = "other ubuntu ecosystem"
			}
			report.Skipped[reason]++
			continue
		}
		if hasDistro && (((strings.HasPrefix(distro, "esm-") && !strings.Contains(eco, ":Pro:")) || (distro == codename && strings.Contains(eco, ":Pro:"))) || !distroMatchesCodename(distro, codename)) {
			report.Skipped["contradictory identifiers"]++
			report.Coverage = append(report.Coverage, correlate.CoverageGap{Source: "osv", Reason: "contradictory identifiers for " + aff.Package.Name})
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
		disclosure := nonEmptyPtr(rec.Published)
		if len(aff.DatabaseSpecific.CvesMap.Cves) == 0 && strings.HasPrefix(rec.ID, "UBUNTU-CVE-") {
			id := strings.TrimPrefix(rec.ID, "UBUNTU-")
			out = append(out, correlate.Advisory{CVE: id, Ranges: ranges, SourcePackage: aff.Package.Name, Status: status, FixedVersion: fixed, Source: "osv", Ecosystem: eco, Availability: aff.EcosystemSpecific.Availability, DisclosureDate: disclosure})
		}
		for _, cm := range aff.DatabaseSpecific.CvesMap.Cves {
			adv := correlate.Advisory{
				CVE:            cm.ID,
				Ranges:         ranges,
				SourcePackage:  aff.Package.Name,
				Status:         status,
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

// highestFixedVersion picks the greatest "fixed" event across every range of
// one affected entry, compared with Debian EVR semantics rather than string
// order. A record can carry multiple disjoint ranges with different fix
// versions (e.g. a fix already present on an older point release plus a
// newer fix on the current branch); picking whichever event JSON array
// order happened to iterate last — as this used to do — could reference a
// fix older than one named elsewhere in the same record. This value is only
// ever used for Advisory.FixedVersion (display and the Launchpad-version
// remediation check); exposure classification always evaluates the full
// Ranges data through classifyOSVRanges, never this field. A fixed string
// that fails to parse as a Debian version is skipped when choosing the
// maximum (never trusted for ordering) but is still returned as a fallback
// if no event parses, so one malformed event doesn't blank the field.
func highestFixedVersion(events []string) string {
	fallback := ""
	best := ""
	var bestVer version.Version
	haveBest := false
	for _, v := range events {
		if v == "" {
			continue
		}
		if fallback == "" {
			fallback = v
		}
		parsed, err := version.NewVersion(v)
		if err != nil {
			continue
		}
		if !haveBest || parsed.Compare(bestVer) > 0 {
			best, bestVer, haveBest = v, parsed, true
		}
	}
	if haveBest {
		return best
	}
	return fallback
}

// withdrawnRFC3339 matches the RFC3339 date-time grammar exactly, anchored end
// to end: four-digit year, two-digit month/day, a 'T' or 't' separator, two
// digits each for hour/minute/second, an optional dot-plus-one-or-more-digit
// fractional second, and a zone of 'Z'/'z' or a ±HH:MM numeric offset with two
// digits per field. time.Parse alone is too lenient for a fail-closed check: it
// accepts a one-digit hour ("2025-07-08T1:34:56Z") and out-of-range numeric
// offsets ("+24:00", "+03:60"), any of which would let a malformed value
// silently discard a record. The anchored pattern rejects those syntactically;
// the offset-range and calendar checks below cover the remaining semantics.
var withdrawnRFC3339 = regexp.MustCompile(
	`^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$`)

// withdrawnTimestampValid reports whether an OSV top-level "withdrawn" value is
// a usable RFC3339 retraction timestamp. The caller passes the value exactly as
// it appears in the record (NOT trimmed): the anchored pattern below requires
// the timestamp to span the whole string, so any surrounding whitespace makes a
// padded value fail validation and leaves the record live, per the documented
// fail-closed path.
//
// Validation is strict (fail closed, AGENTS.md): a value counts as withdrawn
// only when it matches the RFC3339 date-time grammar exactly AND passes
// semantic bounds. Syntax is enforced by the anchored withdrawnRFC3339 pattern
// (exactly two digits per field, 'T'/'t' separator, 'Z'/'z' or ±HH:MM zone,
// RFC3339 permits the lower-case forms). The numeric offset's hour (00-23) and
// minute (00-59) are then bounds-checked explicitly because time.Parse does not
// reject out-of-range offsets. Finally time.Parse(time.RFC3339Nano, ...)
// validates the calendar portion — month/day-of-month, hour 00-23, minute
// 00-59, second 00-59; it is given the value upper-cased so a lower-case 't'/'z'
// (which the Go parser rejects but RFC3339 allows) is accepted here. time.Parse
// rejects a leap second (second value 60), so such a value is treated as
// malformed and the record is kept live, per the documented fail-closed path.
func withdrawnTimestampValid(s string) bool {
	if !withdrawnRFC3339.MatchString(s) {
		return false
	}
	// Explicit offset bounds: time.Parse accepts e.g. "+24:00" and "+03:60".
	if last := s[len(s)-1]; last != 'Z' && last != 'z' {
		offH := s[len(s)-5 : len(s)-3] // ±HH:MM -> HH
		offM := s[len(s)-2:]           //           MM
		if offH > "23" || offM > "59" {
			return false
		}
	}
	_, err := time.Parse(time.RFC3339Nano, strings.ToUpper(s))
	return err == nil
}

// isLivepatchNotice reports whether an OSV record id is a Canonical Livepatch
// Security Notice (e.g. "LSN-0113-1"). These describe live-patch module
// coverage, not package fix availability.
func isLivepatchNotice(id string) bool {
	return strings.HasPrefix(id, "LSN-")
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
