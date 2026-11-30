package correlate

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	version "github.com/knqyf263/go-deb-version"
)

// classification is the exposure outcome for one (status, fixed, installed)
// triple, before enrichment and dedupe. State is one of the preserved
// exposure states; detail distinguishes within a state where the
// correlation strategy requires it (currently only a released fix already
// installed, which must stay distinguishable from a bare not-affected).
type classification struct {
	state  ExposureState
	detail string
	// reason is a short human-readable explanation, not meant to be parsed.
	reason string
	// kernelFixUnresolved marks an OVAL kernel reading whose fix ABI exists
	// but could not be resolved; it voids any ABI from other readings of the
	// same CVE, since that ABI alone does not prove the fix.
	kernelFixUnresolved bool
}

// maxNumericRunDigits bounds any single run of consecutive digits allowed in
// a version string. github.com/knqyf263/go-deb-version extracts each digit
// run and converts it with strconv.Atoi, discarding the error; on overflow
// Atoi clips the value to math.MaxInt64, so two different numeric runs beyond
// that width (e.g. "1.99999999999999999999" and "1.999999999999999999999")
// silently compare equal instead of in the order dpkg gives them. There is
// no way to compare such runs correctly through this library, so they are
// rejected rather than risk a wrong answer. Retained from poc/classify.
const maxNumericRunDigits = 15

var (
	epochRegexp    = regexp.MustCompile(`^[0-9]+$`)
	upstreamRegexp = regexp.MustCompile(`^[A-Za-z0-9.+~-]+$`)
	revisionRegexp = regexp.MustCompile(`^[A-Za-z0-9+.~]+$`)
	digitRunRegexp = regexp.MustCompile(`[0-9]+`)
)

// validateDebianVersion strictly checks ver against Debian Policy §5.6.12
// version syntax: an optional numeric epoch followed by ':', an
// upstream_version that starts with a digit and contains only
// [A-Za-z0-9.+~-], and, if a hyphen is present, a non-empty debian_revision
// containing only [A-Za-z0-9+.~] (no further hyphens, since the last hyphen
// in the string is always the separator).
//
// github.com/knqyf263/go-deb-version parses more than this permits — it
// accepts underscores and an empty debian_revision (e.g. "1-") — so a string
// must pass this check before being handed to it.
func validateDebianVersion(ver string) error {
	rest := ver
	if idx := strings.IndexByte(rest, ':'); idx >= 0 {
		epoch := rest[:idx]
		if !epochRegexp.MatchString(epoch) {
			return fmt.Errorf("epoch %q must be a non-negative integer", epoch)
		}
		rest = rest[idx+1:]
	}

	upstream := rest
	var revision string
	hasRevision := false
	if idx := strings.LastIndexByte(rest, '-'); idx >= 0 {
		upstream = rest[:idx]
		revision = rest[idx+1:]
		hasRevision = true
	}

	if upstream == "" {
		return errors.New("upstream_version is empty")
	}
	if !unicode.IsDigit(rune(upstream[0])) {
		return fmt.Errorf("upstream_version %q must start with a digit", upstream)
	}
	if !upstreamRegexp.MatchString(upstream) {
		return fmt.Errorf("upstream_version %q contains a character outside [A-Za-z0-9.+~-]", upstream)
	}

	if hasRevision {
		if revision == "" {
			return errors.New("debian_revision is empty after '-'")
		}
		if !revisionRegexp.MatchString(revision) {
			return fmt.Errorf("debian_revision %q contains a character outside [A-Za-z0-9+.~]", revision)
		}
	}

	for _, run := range digitRunRegexp.FindAllString(ver, -1) {
		if len(run) > maxNumericRunDigits {
			return fmt.Errorf("numeric run %q is longer than %d digits and cannot be compared safely", run, maxNumericRunDigits)
		}
	}

	return nil
}

// ValidateDebianVersion reports whether ver is a syntactically valid Debian
// package version (Debian Policy §5.6.12). It is the exported entry point to
// validateDebianVersion for callers outside this package — the Debian feed
// provider validates a tracker row's fixed_version with it before mapping
// (design §5.1), so both sides share one strict parse and can never diverge.
func ValidateDebianVersion(ver string) error { return validateDebianVersion(ver) }

// compareVersions returns the sign of a - b using full Debian EVR semantics,
// after validating both strings. It returns an error if either string fails
// the strict §5.6.12 check so callers can fail closed to UNKNOWN rather than
// trusting go-deb-version's looser parse.
func compareVersions(a, b string) (int, error) {
	if err := validateDebianVersion(a); err != nil {
		return 0, fmt.Errorf("version %q: %w", a, err)
	}
	if err := validateDebianVersion(b); err != nil {
		return 0, fmt.Errorf("version %q: %w", b, err)
	}
	va, err := version.NewVersion(a)
	if err != nil {
		return 0, fmt.Errorf("version %q unparsable: %w", a, err)
	}
	vb, err := version.NewVersion(b)
	if err != nil {
		return 0, fmt.Errorf("version %q unparsable: %w", b, err)
	}
	return va.Compare(vb), nil
}

// classify maps an Ubuntu CVE Tracker status and (for "released") a fixed
// version against an installed source-package version to an exposure
// classification. installedVersion and fixedVersion are Debian version
// strings compared with full Debian EVR semantics, never lexicographically.
//
// This is the complete status→exposure mapping from docs/feasibility.md
// step 4 / docs/backlog.md #7: no status outside the recognized set, and no
// unparsable released comparison, may ever produce NOT_EXPOSED.
func classify(status, fixedVersion, installedVersion string) classification {
	switch status {
	case "not-affected":
		return classification{state: NotExposed, detail: DetailNotAffected, reason: "status is not-affected"}
	case "DNE":
		return classification{state: NotExposed, detail: DetailDNE, reason: "status is DNE (does not exist for this release)"}

	case "released":
		if fixedVersion == "" {
			return classification{state: Unknown, reason: "released status but fixed version is empty/unparsable"}
		}
		cmp, err := compareVersions(installedVersion, fixedVersion)
		if err != nil {
			return classification{state: Unknown, reason: fmt.Sprintf("released status but a version could not be validly parsed: %v", err)}
		}
		if cmp < 0 {
			return classification{state: VulnerableFixAvailable, reason: "installed version is below the fixed version"}
		}
		return classification{state: NotExposed, detail: DetailFixedInstalled, reason: "installed version already meets or exceeds the fixed version"}

	case "needed":
		return classification{state: VulnerableNoFix, reason: "status is needed: no fix exists yet"}

	case "deferred":
		return classification{state: VulnerableDeferred, reason: "status is deferred: fix postponed"}

	case "ignored":
		return classification{state: IgnoredNoFix, reason: "status is ignored: Canonical decided not to fix"}

	case "pending":
		return classification{state: Pending, reason: "status is pending"}

	case "needs-triage":
		return classification{state: Unknown, reason: "status is needs-triage: not yet assessed"}

	default:
		return classification{state: Unknown, reason: "unrecognized status: " + status}
	}
}

// SummaryLabelFor maps an ExposureState plus its ExposureDetail to the
// coarse four-label summary vocabulary from docs/architecture.md §Issue #7
// label mapping. It is a pure view: nothing uncertain or still-vulnerable
// ever maps to NOT_AFFECTED or FIXED.
func SummaryLabelFor(state ExposureState, detail string) SummaryLabel {
	switch state {
	case NotExposed:
		if detail == DetailFixedInstalled {
			return LabelFixed
		}
		return LabelNotAffected
	case Unknown:
		return LabelUnknown
	default:
		// VULNERABLE_FIX_AVAILABLE, VULNERABLE_NO_FIX, VULNERABLE_DEFERRED,
		// IGNORED_NO_FIX, PENDING all surface as AFFECTED.
		return LabelAffected
	}
}

// classifyOSVRanges evaluates the union of all supported half-open intervals.
func classifyOSVRanges(ranges []OSVRange, installed string) classification {
	unknown := classification{state: Unknown, reason: "unsupported or malformed OSV range"}
	if len(ranges) == 0 || validateDebianVersion(installed) != nil {
		return unknown
	}
	affected := false
	openAffected := false
	for _, r := range ranges {
		if r.Type != "ECOSYSTEM" || len(r.Events) == 0 {
			return unknown
		}
		open := false
		start := ""
		for _, event := range r.Events {
			if len(event) != 1 {
				return unknown
			}
			if v, ok := event["introduced"]; ok {
				if open || v == "" {
					return unknown
				}
				if v != "0" {
					if validateDebianVersion(v) != nil {
						return unknown
					}
				}
				start, open = v, true
			} else if v, ok := event["fixed"]; ok {
				if !open || validateDebianVersion(v) != nil {
					return unknown
				}
				if start != "0" {
					c, e := compareVersions(start, v)
					if e != nil || c >= 0 {
						return unknown
					}
				}
				lower := true
				if start != "0" {
					c, e := compareVersions(installed, start)
					if e != nil {
						return unknown
					}
					lower = c >= 0
				}
				c, e := compareVersions(installed, v)
				if e != nil {
					return unknown
				}
				if lower && c < 0 {
					affected = true
				}
				open = false
			} else {
				return unknown
			}
		}
		if open {
			if start == "0" {
				affected = true
				openAffected = true
			} else {
				c, e := compareVersions(installed, start)
				if e != nil {
					return unknown
				}
				affected = affected || c >= 0
				openAffected = openAffected || c >= 0
			}
		}
	}
	if openAffected {
		return classification{state: VulnerableNoFix, reason: "installed version falls in an open OSV range"}
	}
	if affected {
		return classification{state: VulnerableFixAvailable, reason: "installed version falls in an affected OSV range"}
	}
	return classification{state: NotExposed, detail: DetailFixedInstalled}
}
