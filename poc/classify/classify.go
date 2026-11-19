// Package classify maps an Ubuntu CVE Tracker status plus a Debian-EVR
// version comparison to one of the preserved, distinct exposure states
// required by docs/feasibility.md ("Recommended correlation strategy",
// step 4). No status is ever collapsed into a blanket "not exposed" except
// the two the document explicitly allows (not-affected, DNE).
//
// Classify only answers the exposure question. Remediation (whether a fix
// is actually installable on this host right now, and whether it is
// ESM/Pro-gated) is a separate, later check per step 5 of the same
// document and is out of scope for this PoC.
package classify

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	version "github.com/knqyf263/go-deb-version"
)

// State is one of the preserved exposure states from the correlation
// strategy. Every value here is distinct on purpose: ignored, pending,
// deferred, needs-triage and unknown must never be reportable as clean.
type State string

const (
	// NotExposed covers not-affected/DNE, and "released" with the fix
	// already installed (installed >= fixed) — see Detail for telling
	// those two apart.
	NotExposed State = "NOT_EXPOSED"
	// VulnerableFixAvailable is "released" with installed < fixed: Canonical
	// has shipped a fix and the host does not have it yet. Exposure only —
	// it does not assert the fix is actually installable right now.
	VulnerableFixAvailable State = "VULNERABLE_FIX_AVAILABLE"
	// VulnerableNoFix is status "needed": Canonical has assessed the CVE
	// against this package and no fix exists yet.
	VulnerableNoFix State = "VULNERABLE_NO_FIX"
	// VulnerableDeferred is status "deferred": a fix exists in principle but
	// Canonical has postponed shipping it. Still exposed.
	VulnerableDeferred State = "VULNERABLE_DEFERRED"
	// IgnoredNoFix is status "ignored": Canonical assessed the CVE and
	// decided not to fix it. The package can still be vulnerable.
	IgnoredNoFix State = "IGNORED_NO_FIX"
	// Pending is status "pending" per Canonical's documented status values.
	Pending State = "PENDING"
	// Unknown covers needs-triage, any unrecognized/unparsable status
	// string, and "released" with an empty/unparsable fixed version —
	// fail closed rather than guessing exposed or not.
	Unknown State = "UNKNOWN"
)

// Detail further distinguishes within a State where the correlation
// strategy calls for it (currently only "released" with the fix already
// installed, which the document says must stay distinguishable from a
// bare not-affected/DNE even though both map to NotExposed).
type Detail string

const (
	DetailNone           Detail = ""
	DetailFixedInstalled Detail = "FIXED_INSTALLED"
)

// Result is the outcome of classifying one (CVE, source package, installed
// version) triple.
type Result struct {
	State  State
	Detail Detail
	// Reason is a short human-readable explanation, not meant to be parsed.
	Reason string
}

// maxNumericRunDigits bounds any single run of consecutive digits allowed
// in a version string. github.com/knqyf263/go-deb-version extracts each
// digit run and converts it with strconv.Atoi, discarding the error; on
// overflow Atoi clips the value to math.MaxInt64, so two different numeric
// runs beyond that width (e.g. "1.99999999999999999999" and
// "1.999999999999999999999") silently compare equal instead of in the
// order dpkg gives them. There is no way to compare such runs correctly
// through this library, so they are rejected rather than risk a wrong
// answer.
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
// [A-Za-z0-9.+~-], and, if a hyphen is present, a non-empty
// debian_revision containing only [A-Za-z0-9+.~] (no further hyphens,
// since the last hyphen in the string is always the separator).
//
// github.com/knqyf263/go-deb-version parses more than this permits — it
// accepts underscores and an empty debian_revision (e.g. "1-") — so a
// string must pass this check before being handed to it.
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

// Classify maps an Ubuntu CVE Tracker status and (for "released") a fixed
// version against an installed source-package version to an exposure
// Result. installedVersion and fixedVersion are Debian version strings
// compared with full Debian EVR semantics (epoch/upstream/revision), never
// lexicographically.
func Classify(status, fixedVersion, installedVersion string) Result {
	switch status {
	case "not-affected", "DNE":
		return Result{State: NotExposed, Reason: "status is " + status}

	case "released":
		if fixedVersion == "" {
			return Result{State: Unknown, Reason: "released status but fixed version is empty/unparsable"}
		}
		if err := validateDebianVersion(fixedVersion); err != nil {
			return Result{State: Unknown, Reason: fmt.Sprintf("released status but fixed version %q is not a valid Debian version: %v", fixedVersion, err)}
		}
		if err := validateDebianVersion(installedVersion); err != nil {
			return Result{State: Unknown, Reason: fmt.Sprintf("installed version %q is not a valid Debian version: %v", installedVersion, err)}
		}
		fixedV, err := version.NewVersion(fixedVersion)
		if err != nil {
			return Result{State: Unknown, Reason: fmt.Sprintf("released status but fixed version %q is unparsable: %v", fixedVersion, err)}
		}
		installedV, err := version.NewVersion(installedVersion)
		if err != nil {
			return Result{State: Unknown, Reason: fmt.Sprintf("installed version %q is unparsable: %v", installedVersion, err)}
		}
		if installedV.LessThan(fixedV) {
			return Result{State: VulnerableFixAvailable, Reason: "installed version is below the fixed version"}
		}
		return Result{State: NotExposed, Detail: DetailFixedInstalled, Reason: "installed version already meets or exceeds the fixed version"}

	case "needed":
		return Result{State: VulnerableNoFix, Reason: "status is needed: no fix exists yet"}

	case "deferred":
		return Result{State: VulnerableDeferred, Reason: "status is deferred: fix postponed"}

	case "ignored":
		return Result{State: IgnoredNoFix, Reason: "status is ignored: Canonical decided not to fix"}

	case "pending":
		return Result{State: Pending, Reason: "status is pending"}

	case "needs-triage":
		return Result{State: Unknown, Reason: "status is needs-triage: not yet assessed"}

	default:
		return Result{State: Unknown, Reason: "unrecognized status: " + status}
	}
}
