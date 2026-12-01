package feeds

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/jotadcc/hfai/internal/correlate"

	version "github.com/knqyf263/go-deb-version"
)

// The Debian security-tracker JSON (design §4) is the status-of-record primary
// feed for bookworm/trixie. Its shape is
//
//	{source_package: {CVE: {description, scope, debianbug,
//	   releases: {codename: {status, repositories: {suite: version},
//	   fixed_version?, urgency, nodsa?, nodsa_reason?}}}}}
//
// It is ~93 MB. To stay within the Debian scan memory budget it is parsed with
// a streaming json.Decoder straight from the cache file, keeping only rows for
// the detected codename and the wanted (installed) source packages; every other
// source package's value is skipped without being decoded into Go objects.

// debianTrackerRelease is one release row under a CVE. Only the fields HFAI maps
// are decoded; free-text (nodsa, next_point_update) is ignored.
type debianTrackerRelease struct {
	Status       string            `json:"status"`
	Repositories map[string]string `json:"repositories"`
	FixedVersion string            `json:"fixed_version"`
	Urgency      string            `json:"urgency"`
	NoDSAReason  string            `json:"nodsa_reason"`
}

type debianTrackerCVE struct {
	Releases map[string]debianTrackerRelease `json:"releases"`
}

// ParseDebianTracker streams the tracker JSON and returns advisories keyed by
// source package, for codename, restricted to the wanted source packages. A nil
// or empty wanted set keeps every package (used by small-fixture tests). The
// decoder reads one top-level (source package -> CVE map) pair at a time and
// skips the value of any package not in wanted without materializing it.
func ParseDebianTracker(r io.Reader, codename string, wanted map[string]bool) (map[string][]correlate.Advisory, error) {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("feeds: debian tracker: read opening token: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, fmt.Errorf("feeds: debian tracker: expected a JSON object, got %v", tok)
	}
	out := make(map[string][]correlate.Advisory)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("feeds: debian tracker: read source package key: %w", err)
		}
		pkg, _ := keyTok.(string)
		if len(wanted) > 0 && !wanted[pkg] {
			if err := skipJSONValue(dec); err != nil {
				return nil, fmt.Errorf("feeds: debian tracker: skip %q: %w", pkg, err)
			}
			continue
		}
		var cves map[string]debianTrackerCVE
		if err := dec.Decode(&cves); err != nil {
			return nil, fmt.Errorf("feeds: debian tracker: decode %q: %w", pkg, err)
		}
		for cve, c := range cves {
			adv, ok := debianTrackerAdvisory(pkg, cve, codename, c)
			if ok {
				out[pkg] = append(out[pkg], adv)
			}
		}
	}
	return out, nil
}

// skipJSONValue consumes exactly one JSON value from the decoder (used to skip
// an unwanted source package's CVE map) without building Go objects for it,
// balancing nested objects/arrays by token depth.
func skipJSONValue(dec *json.Decoder) error {
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
	}
}

// observedDebianUrgencies is the exact set of tracker urgency values verified in
// the design survey (after stripping a trailing "*"). Any other value fails
// validation (§5.1) and the row becomes UNKNOWN.
var observedDebianUrgencies = map[string]bool{
	"unimportant": true, "not yet assigned": true, "low": true,
	"medium": true, "high": true, "end-of-life": true,
}

// debianTrackerAdvisory maps one tracker CVE row for the host codename to a
// normalized advisory in the existing status vocabulary (design §5.2), after
// validating every field (§5.1). ok is false only when neither the package/CVE
// nor a host-codename row is present enough to say anything (package or CVE
// absent → no finding); a present-but-empty host row still yields an UNKNOWN
// advisory so a missing verdict never reads as clean.
func debianTrackerAdvisory(pkg, cve, codename string, c debianTrackerCVE) (correlate.Advisory, bool) {
	row, ok := c.Releases[codename]
	if !ok {
		// Package and CVE are in the tracker but there is no row for the host
		// codename: fail closed to UNKNOWN rather than read it as not affected.
		return correlate.Advisory{
			CVE: cve, SourcePackage: pkg, Source: "debian-tracker",
			Status:      "needs-triage",
			Annotations: []string{"no tracker row for " + codename},
		}, true
	}

	adv := correlate.Advisory{CVE: cve, SourcePackage: pkg, Source: "debian-tracker"}
	urgency := strings.TrimSuffix(strings.TrimSpace(row.Urgency), "*")

	// §5.1 field validation first; no field may mask another invalid field.
	var invalid []string
	switch row.Status {
	case "resolved", "open", "undetermined":
	default:
		invalid = append(invalid, fmt.Sprintf("status=%q", row.Status))
	}
	if !observedDebianUrgencies[urgency] {
		invalid = append(invalid, fmt.Sprintf("urgency=%q", row.Urgency))
	}
	switch row.NoDSAReason {
	case "", "postponed", "ignored":
	default:
		invalid = append(invalid, fmt.Sprintf("nodsa_reason=%q", row.NoDSAReason))
	}
	if row.FixedVersion != "" && row.FixedVersion != "0" && correlate.ValidateDebianVersion(row.FixedVersion) != nil {
		invalid = append(invalid, fmt.Sprintf("fixed_version=%q", row.FixedVersion))
	}
	if len(invalid) > 0 {
		adv.Status = "debian-invalid"
		adv.Annotations = []string{"debian: invalid tracker row (" + strings.Join(invalid, ", ") + ")"}
		return adv, true
	}

	// Severity (§5.3): only high/medium/low are Canonical-style priorities.
	switch urgency {
	case "high", "medium", "low":
		adv.Priority = urgency
	}
	// unimportant is informational (§5.3); the scorer applies the guarded rule.
	if urgency == "unimportant" {
		adv.Informational = true
		adv.Annotations = append(adv.Annotations, "debian: unimportant")
	}

	// Status classification (§5.2), precedence top to bottom.
	switch {
	case row.Status == "resolved" && row.FixedVersion == "0":
		adv.Status = "not-affected"
		// not-affected is a release-level verdict about Debian's own packages
		// (§5.4): applied to the installed source, annotated, and overridable by
		// an OSV range that places the installed version inside an affected one.
		adv.Annotations = append(adv.Annotations, "release-level verdict (Debian tracker)")
	case row.Status == "resolved" && row.FixedVersion != "":
		adv.Status = "released"
		adv.FixedVersion = row.FixedVersion
	case row.Status == "resolved": // resolved, no fixed_version
		adv.Status = "released" // classify → UNKNOWN (empty fixed version)
	case row.Status == "open" && row.NoDSAReason == "postponed":
		adv.Status = "deferred"
	case row.Status == "open" && row.NoDSAReason == "ignored":
		adv.Status = "ignored"
	case row.Status == "open" && urgency == "end-of-life":
		adv.Status = "ignored"
	case row.Status == "open":
		adv.Status = "needed"
	default: // undetermined
		adv.Status = "needs-triage"
	}

	// §5.2: independently annotate every valid end-of-life row (any status),
	// without overriding the classified state.
	if urgency == "end-of-life" {
		adv.Annotations = append(adv.Annotations, "debian: package out of security support")
	}

	// §5.5: the repositories map proves only that Debian published a fixed
	// version in a suite, never that the host can install it. Carry it as the
	// verified publication note; remediation stays UNKNOWN until host apt
	// evidence is wired, and the note becomes that UNKNOWN remediation's detail.
	adv.PublicationNote = publishedRemediationNote(codename, row)

	sort.Strings(adv.Annotations)
	return adv, true
}

// publishedRemediationNote renders the Debian tracker's publication evidence for
// one release row as "fix published in <suite> <version>", restricted per design
// §5.5 / review item 5 so it can never claim an unpublished fix:
//
//   - only a resolved row (an open/undetermined row is not a published fix);
//   - only the host suite (<codename>) and <codename>-security, never backports
//     or another release's suite;
//   - only when the row carries a valid fixed version (not "" or "0") and the
//     suite's published version is at or above it (Debian EVR comparison).
//
// The -security suite is preferred so the note is deterministic. An empty string
// means there is no publication evidence for this row.
func publishedRemediationNote(codename string, row debianTrackerRelease) string {
	if row.Status != "resolved" {
		return ""
	}
	fixed := row.FixedVersion
	if fixed == "" || fixed == "0" {
		return ""
	}
	fv, err := version.NewVersion(fixed)
	if err != nil {
		return ""
	}
	for _, suite := range []string{codename + "-security", codename} {
		published, ok := row.Repositories[suite]
		if !ok {
			continue
		}
		pv, err := version.NewVersion(published)
		if err != nil {
			continue // an unparsable published version is not usable evidence
		}
		if pv.Compare(fv) >= 0 {
			return fmt.Sprintf("fix published in %s %s", suite, published)
		}
	}
	return ""
}
