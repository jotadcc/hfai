package classify

import (
	"os"
	"os/exec"
	"testing"

	"github.com/jotadcc/hfai/poc/cvetracker"
	version "github.com/knqyf263/go-deb-version"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		name             string
		status           string
		fixedVersion     string
		installedVersion string
		wantState        State
		wantDetail       Detail
	}{
		// --- the five real validation cases (docs/feasibility.md) ---
		{
			// CVE-2024-11003 / needrestart / noble / released / fixed 3.6-7ubuntu4.3.
			// Installed version is SYNTHETIC: no earlier real noble needrestart
			// version is present in any fixture (the OSV range just says
			// "introduced: 0"), so a tilde-suffixed variant of the real fixed
			// version is used. It is a deliberately constructed edge case
			// (Debian EVR rules sort any "~"-suffixed string below the plain
			// version it decorates), not a value backed by any fixture.
			name:   "case1 needrestart CVE-2024-11003 below fixed (synthetic installed version)",
			status: "released", fixedVersion: "3.6-7ubuntu4.3", installedVersion: "3.6-7ubuntu4.3~test",
			wantState: VulnerableFixAvailable,
		},
		{
			// CVE-2026-124757 / needrestart / noble / released / fixed 3.6-7ubuntu4.6.
			// Installed version 3.6-7ubuntu4.5 is REAL: docs/feasibility.md
			// records it as the version packages.ubuntu.com showed for
			// needrestart/noble at the same moment Launchpad showed 4.6
			// published (a cache-staleness observation, not a synthetic value).
			// NOTE: CVE-2026-124757's "released" status is a point-in-time
			// snapshot captured 2026-11-19 (see feasibility.md caution) — it is
			// not re-verified live by this test.
			name:   "case2 needrestart CVE-2026-124757 below fixed (real prior version)",
			status: "released", fixedVersion: "3.6-7ubuntu4.6", installedVersion: "3.6-7ubuntu4.5",
			wantState: VulnerableFixAvailable,
		},
		{
			name:   "case2 needrestart CVE-2026-124757 fix already installed",
			status: "released", fixedVersion: "3.6-7ubuntu4.6", installedVersion: "3.6-7ubuntu4.6",
			wantState: NotExposed, wantDetail: DetailFixedInstalled,
		},
		{
			// CVE-2026-121876 / systemd / noble / deferred. The installed
			// version is a HYPOTHETICAL placeholder (no systemd row exists in
			// any Stage 0 fixture) — the deferred state does not depend on it.
			name:   "case3 systemd CVE-2026-121876 deferred (hypothetical installed version)",
			status: "deferred", fixedVersion: "", installedVersion: "255.4-1ubuntu8.4",
			wantState: VulnerableDeferred,
		},
		{
			// CVE-2024-3094 / xz-utils / noble / not-affected. Installed
			// version is a HYPOTHETICAL placeholder — not-affected does not
			// depend on it.
			name:   "case4 xz-utils CVE-2024-3094 not-affected (hypothetical installed version)",
			status: "not-affected", fixedVersion: "5.4.5-0.3", installedVersion: "5.4.5-0.3ubuntu0.2",
			wantState: NotExposed,
		},
		{
			// CVE-2026-97699 / mistune / noble / needs-triage. Installed
			// version is a HYPOTHETICAL placeholder — needs-triage does not
			// depend on it.
			name:   "case5 mistune CVE-2026-97699 needs-triage (hypothetical installed version)",
			status: "needs-triage", fixedVersion: "", installedVersion: "3.0.2-1",
			wantState: Unknown,
		},

		// --- synthetic states not present in any real Stage 0 fixture ---
		{
			name:   "synthetic needed",
			status: "needed", fixedVersion: "", installedVersion: "1.0-1",
			wantState: VulnerableNoFix,
		},
		{
			name:   "synthetic ignored",
			status: "ignored", fixedVersion: "", installedVersion: "1.0-1",
			wantState: IgnoredNoFix,
		},
		{
			name:   "synthetic pending",
			status: "pending", fixedVersion: "", installedVersion: "1.0-1",
			wantState: Pending,
		},
		{
			name:   "synthetic DNE",
			status: "DNE", fixedVersion: "", installedVersion: "1.0-1",
			wantState: NotExposed,
		},
		{
			name:   "synthetic unrecognized status fails closed",
			status: "something-canonical-invented-later", fixedVersion: "", installedVersion: "1.0-1",
			wantState: Unknown,
		},
		{
			name:   "synthetic released with empty fixed version is unknown",
			status: "released", fixedVersion: "", installedVersion: "1.0-1",
			wantState: Unknown,
		},
		{
			name:   "synthetic released with unparsable fixed version is unknown",
			status: "released", fixedVersion: "not a version###", installedVersion: "1.0-1",
			wantState: Unknown,
		},

		// --- invalid Debian version syntax must fail closed to UNKNOWN,
		// never NOT_EXPOSED, even though go-deb-version itself would parse
		// these without error ---
		{
			name:   "synthetic fixed version with underscore is unknown (go-deb-version wrongly accepts underscore)",
			status: "released", fixedVersion: "1.0_1-1", installedVersion: "1.0-1",
			wantState: Unknown,
		},
		{
			name:   "synthetic installed version with underscore is unknown",
			status: "released", fixedVersion: "1.0-1", installedVersion: "1.0_1-1",
			wantState: Unknown,
		},
		{
			name:   "synthetic fixed version with empty revision '1-' is unknown (go-deb-version wrongly accepts it)",
			status: "released", fixedVersion: "1-", installedVersion: "1.0-1",
			wantState: Unknown,
		},
		{
			name:   "synthetic installed version with leading non-digit upstream is unknown",
			status: "released", fixedVersion: "1.0-1", installedVersion: "a1.0-1",
			wantState: Unknown,
		},
		{
			name:   "synthetic fixed version with 16-digit numeric run is unknown (overflow in go-deb-version)",
			status: "released", fixedVersion: "1.9999999999999999", installedVersion: "1.0-1",
			wantState: Unknown,
		},
		{
			// This is the BLOCKER scenario: go-deb-version clips both of these
			// overflowing numeric runs to the same machine-int value and treats
			// them as equal, while dpkg --compare-versions says the installed
			// version is less than the fixed version. Both must be rejected
			// before comparison rather than silently misclassified as clean.
			name:   "synthetic overflowing numeric runs are unknown, not silently equal",
			status: "released", fixedVersion: "1.999999999999999999999", installedVersion: "1.99999999999999999999",
			wantState: Unknown,
		},

		// --- Debian EVR edge cases: synthetic version pairs chosen to
		// exercise specific ordering rules, not values from any fixture ---
		{
			name:   "epoch dominates upstream version",
			status: "released", fixedVersion: "2.0", installedVersion: "1:1.0",
			wantState: NotExposed, wantDetail: DetailFixedInstalled, // 1:1.0 > 2.0
		},
		{
			name:   "tilde sorts below the version it decorates",
			status: "released", fixedVersion: "1.0", installedVersion: "1.0~rc1",
			wantState: VulnerableFixAvailable, // 1.0~rc1 < 1.0
		},
		{
			name:   "backport ubuntu revision 4.3 below 4.6",
			status: "released", fixedVersion: "3.6-7ubuntu4.6", installedVersion: "3.6-7ubuntu4.3",
			wantState: VulnerableFixAvailable,
		},
		{
			name:   "backports suffix sorts below the non-backport version",
			status: "released", fixedVersion: "1.0-1", installedVersion: "1.0-1~bpo12+1",
			wantState: VulnerableFixAvailable,
		},
		{
			name:   "binNMU +b1 suffix sorts above the plain source version",
			status: "released", fixedVersion: "2.3.2-2", installedVersion: "2.3.2-2+b1",
			wantState: NotExposed, wantDetail: DetailFixedInstalled,
		},
		{
			name:   "ubuntu4.10 sorts above ubuntu4.9 (non-lexicographic)",
			status: "released", fixedVersion: "3.6-7ubuntu4.9", installedVersion: "3.6-7ubuntu4.10",
			wantState: NotExposed, wantDetail: DetailFixedInstalled,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Classify(c.status, c.fixedVersion, c.installedVersion)
			if got.State != c.wantState {
				t.Errorf("State = %q, want %q (reason: %s)", got.State, c.wantState, got.Reason)
			}
			if got.Detail != c.wantDetail {
				t.Errorf("Detail = %q, want %q", got.Detail, c.wantDetail)
			}
			if got.Reason == "" {
				t.Error("Reason should never be empty")
			}
		})
	}
}

// fixtureFixedVersion reads the released fixed version for sourcePackage on
// releaseCodename out of a real Ubuntu CVE Tracker fixture, instead of
// hard-coding it, so the value tracked here can't drift from the fixture.
func fixtureFixedVersion(t *testing.T, cveFixture, sourcePackage, releaseCodename string) string {
	t.Helper()
	f, err := os.Open("../../testdata/stage0/ubuntu-cve-tracker/" + cveFixture)
	if err != nil {
		t.Fatalf("open fixture %s: %v", cveFixture, err)
	}
	defer f.Close()
	cve, err := cvetracker.Parse(f)
	if err != nil {
		t.Fatalf("parse %s: %v", cveFixture, err)
	}
	st, ok := cve.StatusFor(sourcePackage, releaseCodename)
	if !ok {
		t.Fatalf("no %s status for %s in %s", releaseCodename, sourcePackage, cveFixture)
	}
	if st.Status != "released" {
		t.Fatalf("%s/%s in %s has status %q, want released", sourcePackage, releaseCodename, cveFixture, st.Status)
	}
	return st.Description
}

// TestDpkgCompareVersionsCrossCheck cross-checks version pairs against the
// real dpkg --compare-versions binary, per docs/data-sources.md's plan to
// catch any divergence from go-deb-version before trusting it. Skips if
// dpkg is not on PATH. Only pairs that validateDebianVersion accepts belong
// here — inputs it rejects are covered by TestClassify's fail-closed cases
// instead, since dpkg has no concept of "rejected as unsafe to compare".
func TestDpkgCompareVersionsCrossCheck(t *testing.T) {
	dpkgPath, err := exec.LookPath("dpkg")
	if err != nil {
		t.Skip("dpkg binary not found on PATH; skipping cross-check")
	}

	// Real needrestart/noble fixed versions, read from the fixtures rather
	// than hard-coded: CVE-2024-11003 shipped 3.6-7ubuntu4.3, superseded by
	// 3.6-7ubuntu4.6 for CVE-2026-124757.
	fixedCVE2024_11003 := fixtureFixedVersion(t, "CVE-2024-11003.json", "needrestart", "noble")
	fixedCVE2026_124757 := fixtureFixedVersion(t, "CVE-2026-124757.json", "needrestart", "noble")

	pairs := []struct {
		a, op, b string
	}{
		{"1:1.0", "gt", "2.0"},
		{"1.0~rc1", "lt", "1.0"},
		{fixedCVE2024_11003, "lt", fixedCVE2026_124757},
		{"1.0-1~bpo12+1", "lt", "1.0-1"},
		{"2.3.2-2+b1", "gt", "2.3.2-2"},
		{"3.6-7ubuntu4.10", "gt", "3.6-7ubuntu4.9"},
		{fixedCVE2026_124757, "eq", fixedCVE2026_124757},
	}

	for _, p := range pairs {
		t.Run(p.a+"_"+p.op+"_"+p.b, func(t *testing.T) {
			cmd := exec.Command(dpkgPath, "--compare-versions", p.a, p.op, p.b)
			if err := cmd.Run(); err != nil {
				t.Fatalf("dpkg --compare-versions %s %s %s: real dpkg disagrees: %v", p.a, p.op, p.b, err)
			}

			va, err := version.NewVersion(p.a)
			if err != nil {
				t.Fatalf("go-deb-version cannot parse %q: %v", p.a, err)
			}
			vb, err := version.NewVersion(p.b)
			if err != nil {
				t.Fatalf("go-deb-version cannot parse %q: %v", p.b, err)
			}

			var ok bool
			switch p.op {
			case "gt":
				ok = va.GreaterThan(vb)
			case "lt":
				ok = va.LessThan(vb)
			case "eq":
				ok = va.Equal(vb)
			}
			if !ok {
				t.Errorf("go-deb-version disagrees with dpkg --compare-versions on %s %s %s", p.a, p.op, p.b)
			}
		})
	}
}

// TestValidateDebianVersion directly exercises validateDebianVersion with
// strings go-deb-version itself parses without error but that Debian
// Policy §5.6.12 does not permit, plus the numeric-run overflow guard, plus
// valid edge cases that must keep working.
func TestValidateDebianVersion(t *testing.T) {
	cases := []struct {
		name    string
		version string
		wantErr bool
	}{
		{"empty string", "", true},
		{"underscore in upstream_version", "1_0-1", true},
		{"underscore in debian_revision", "1.0-1_ubuntu1", true},
		{"empty debian_revision after hyphen", "1-", true},
		{"upstream_version starting with a letter", "a1.0-1", true},
		{"16-digit numeric run exceeds the overflow guard", "1.9999999999999999", true},
		{"15-digit numeric run is the allowed boundary", "1.999999999999999-1", false},
		{"epoch", "1:1.2.3-1", false},
		{"tilde pre-release marker", "1.0~rc1", false},
		{"non-lexicographic ubuntu revision", "3.6-7ubuntu4.10", false},
		{"binNMU +b1 suffix", "2.3.2-2+b1", false},
		{"backports suffix", "1.0-1~bpo12+1", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateDebianVersion(c.version)
			if c.wantErr && err == nil {
				t.Errorf("validateDebianVersion(%q) = nil, want an error", c.version)
			}
			if !c.wantErr && err != nil {
				t.Errorf("validateDebianVersion(%q) = %v, want nil", c.version, err)
			}
		})
	}
}
