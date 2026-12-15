package render

// Every finding and result in this file is SYNTHETIC (CVE-SYNTHETIC-*,
// pkg-N, and kernel source names that mirror Ubuntu naming). The golden file
// in testdata/ is generated from them, not captured from a host.

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/score"
)

var update = flag.Bool("update", false, "rewrite golden files")

var ansi = regexp.MustCompile("\x1b\\[[0-9;]*m")

func sp(s string) *string { return &s }
func bp(b bool) *bool     { return &b }

var now = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

func fnd(cve, pkg, prio string, st correlate.ExposureState, rem correlate.RemediationStatus, date string) correlate.Finding {
	f := correlate.Finding{CVE: cve, SourcePackage: pkg, InstalledVersion: "1.0-1", Exposure: st, Priority: prio, Remediation: correlate.Remediation{Status: rem}}
	if date != "" {
		f.DisclosureDate = sp(date)
	}
	return f
}

// sample is a small scan: a kernel with a pending fix, a known-exploited
// finding with no fix, an unknown and some clean ones.
func sample() ([]correlate.Finding, score.Result) {
	k1 := fnd("CVE-SYNTHETIC-0001", "linux-signed", "high", correlate.VulnerableFixAvailable, correlate.RemediationNoVerifiedPath, "2026-11-18T00:00:00Z")
	k1.FixedKernelABI = "0:6.8.0-149"
	k2 := fnd("CVE-SYNTHETIC-0002", "linux", "medium", correlate.VulnerableFixAvailable, correlate.RemediationNoVerifiedPath, "20260301")
	k2.FixedKernelABI = "0:6.8.0-149"
	exploited := fnd("CVE-SYNTHETIC-0003", "pkg-1", "critical", correlate.VulnerableNoFix, correlate.RemediationUnknown, "2026-11-19")
	exploited.KnownExploited = bp(true)
	fs := []correlate.Finding{
		k1, k2, exploited,
		fnd("CVE-SYNTHETIC-0004", "pkg-2", "low", correlate.Unknown, correlate.RemediationUnknown, ""),
		fnd("CVE-SYNTHETIC-0005", "pkg-3", "high", correlate.NotExposed, correlate.RemediationUnknown, "2026-11-10"),
		fnd("CVE-SYNTHETIC-0006", "pkg-4", "medium", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT, "not a date"),
	}
	fresh := []correlate.FeedFreshness{{Source: "osv", FetchedAt: "2026-11-19T00:00:00Z"}, {Source: "oval", FetchedAt: "2026-11-19T00:00:00Z"}}
	return fs, score.Score(correlate.Result{Findings: fs, Assessable: true, Freshness: fresh})
}

func render(t *testing.T, res score.Result, fs []correlate.Finding, o Options) string {
	t.Helper()
	var b bytes.Buffer
	if err := Summary(&b, res, fs, nil, o); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestGolden(t *testing.T) {
	fs, res := sample()
	cases := map[string]Options{
		"summary.golden":                 {Width: 80, Now: now},
		"summary_recent.golden":          {Width: 80, Now: now, Recent: 7 * 24 * time.Hour, RecentLabel: "7d"},
		"summary_narrow.golden":          {Width: 50, Now: now},
		"summary_detailed.golden":        {Width: 80, Now: now, Detailed: true},
		"summary_narrow_detailed.golden": {Width: 50, Now: now, Detailed: true},
	}
	for name, o := range cases {
		got := render(t, res, fs, o)
		path := "testdata/" + name
		if *update {
			if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("%s differs from golden:\n%s", name, got)
		}
	}
}

func TestNoColorHasNoEscapes(t *testing.T) {
	fs, res := sample()
	if out := render(t, res, fs, Options{Width: 80, Now: now}); strings.Contains(out, "\x1b") {
		t.Fatalf("escape codes without color: %q", out)
	}
	colored := render(t, res, fs, Options{Color: true, Width: 80, Now: now})
	if !strings.Contains(colored, "\x1b[") {
		t.Fatal("expected ANSI codes with color enabled")
	}
	if !strings.Contains(colored, "◆") {
		t.Fatal("missing rich icon")
	}
	if strings.Contains(render(t, res, fs, Options{Width: 80}), "◆") {
		t.Fatal("icon in plain output")
	}
}

func TestRecentDoesNotChangeTheScore(t *testing.T) {
	fs, res := sample()
	all := render(t, res, fs, Options{Width: 80, Now: now})
	recent := render(t, res, fs, Options{Width: 80, Now: now, Recent: 7 * 24 * time.Hour, RecentLabel: "7d"})
	score := func(s string) string {
		for _, l := range strings.Split(s, "\n") {
			if strings.HasPrefix(l, "Risk score:") {
				return l
			}
		}
		return ""
	}
	if score(all) == "" || score(all) != score(recent) {
		t.Fatalf("score line changed: %q vs %q", score(all), score(recent))
	}
	for _, want := range []string{"Findings disclosed in the last 7d", "view filter: showing 2 of", "score above is unchanged", "no usable disclosure date"} {
		if !strings.Contains(recent, want) {
			t.Errorf("recent output missing %q:\n%s", want, recent)
		}
	}
	// 2026-03-01 is outside the window; undated findings are reported, not shown.
	// Only the findings list is filtered; the explanation above keeps every
	// ranked contribution because the score is unchanged.
	_, list, _ := strings.Cut(recent, "Findings disclosed in the last 7d")
	if strings.Contains(list, "CVE-SYNTHETIC-0002") || strings.Contains(list, "CVE-SYNTHETIC-0004") {
		t.Errorf("filtered findings shown:\n%s", list)
	}
	if !strings.Contains(list, "CVE-SYNTHETIC-0001") || !strings.Contains(list, "CVE-SYNTHETIC-0003") {
		t.Errorf("recent findings missing:\n%s", list)
	}
	if !strings.Contains(recent, "Why this score") {
		t.Error("explanation dropped by the view filter")
	}
	// The result itself is untouched.
	if _, res2 := sample(); res2.Score != res.Score {
		t.Fatal("scoring is not deterministic")
	}
}

func TestUnavailableOutput(t *testing.T) {
	res := score.Score(correlate.Result{Coverage: []correlate.CoverageGap{{Source: "osv", Reason: "unavailable, no usable cache"}}})
	out := render(t, res, nil, Options{Width: 80, Now: now})
	for _, want := range []string{"Risk score: not available", "Could not assess", "osv: unavailable, no usable cache", score.VerdictUnavailable[:30]} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "/ 100") || strings.Contains(out, "Why this score") {
		t.Errorf("an unavailable assessment shows a score:\n%s", out)
	}
}

func TestWidthIsRespected(t *testing.T) {
	fs, res := sample()
	res.Gaps = append(res.Gaps, strings.Repeat("longtoken", 20))
	for _, w := range []int{40, 50, 80, 120} {
		for _, line := range strings.Split(render(t, res, fs, Options{Width: w, Now: now, Recent: 3 * time.Hour, RecentLabel: "3h"}), "\n") {
			if n := utf8.RuneCountInString(line); n > w {
				t.Errorf("width %d: line of %d runes: %q", w, n, line)
			}
		}
	}
	// A width that is too small falls back to the default.
	if render(t, res, fs, Options{Width: 5, Now: now}) != render(t, res, fs, Options{Width: 80, Now: now}) {
		t.Error("tiny width did not fall back to 80")
	}
}

func TestRemediationIsSeparateAndHonest(t *testing.T) {
	fs, res := sample()
	out := render(t, res, fs, Options{Width: 120, Now: now})
	if !strings.Contains(out, "How to fix") || !strings.Contains(out, "kernel ABI 0:6.8.0-149 or later") || !strings.Contains(out, "2 CVEs") || !strings.Contains(out, "1 CVE,") {
		t.Errorf("kernel action missing:\n%s", out)
	}
	// Nothing claims a fix is verified on this host.
	for _, bad := range []string{"run apt", "apt upgrade", "apt-get"} {
		if strings.Contains(strings.ToLower(out), bad) {
			t.Errorf("output tells the user to run %q", bad)
		}
	}
}

func TestExplainShowsFloorAndModifiers(t *testing.T) {
	fs, res := sample()
	out := render(t, res, fs, Options{Width: 120, Now: now, Detailed: true})
	for _, want := range []string{"Why this score", "known exploited x2.0", "no fix yet x0.25", "known-exploited floor raises it to 85"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

var denylist = []string{"f#ck", "f*ck", "fuck", "fck", "sh*t", "sh#t", "shit", "crap", "damn", "bitch", "asshole", "idiot", "stupid", "dumb", "screwed"}

func TestOutputPassesDenylist(t *testing.T) {
	fs, res := sample()
	outs := []string{
		render(t, res, fs, Options{Width: 80, Now: now}),
		render(t, res, fs, Options{Width: 80, Now: now, Recent: 24 * time.Hour, RecentLabel: "1d"}),
		render(t, score.Score(correlate.Result{}), nil, Options{Width: 80}),
	}
	for _, level := range []string{score.LevelLow, score.LevelModerate, score.LevelHigh, score.LevelCritical} {
		outs = append(outs, score.VerdictFor(level, false))
	}
	for _, out := range outs {
		low := strings.ToLower(out)
		for _, bad := range denylist {
			if strings.Contains(low, bad) {
				t.Errorf("output contains %q:\n%s", bad, out)
			}
		}
	}
}

func TestWrappedDetailsAndActionRequirements(t *testing.T) {
	fs, res := sample()
	res.Actions = []score.Action{{Component: "linux", Status: string(correlate.RemediationAvailableAPT), FixedKernelABI: "0:6.8.0-149", FixedVersion: "1.2.3", CVEs: 1}}
	for _, width := range []int{40, 50} {
		out := render(t, res, fs, Options{Width: width, Now: now, Detailed: true})
		normalized := strings.Join(strings.Fields(out), " ")
		for _, want := range []string{"vulnerable fix available", "pts x", "known exploited x2.0", "kernel ABI 0:6.8.0-149 or later within the validated kernel series", "update to 1.2.3 or newer"} {
			if !strings.Contains(normalized, want) {
				t.Errorf("width %d missing %q: %s", width, want, out)
			}
		}
	}
}

func TestRecentDateSelection(t *testing.T) {
	for _, tc := range []struct {
		name  string
		dates []string
		shown bool
	}{
		{"today", []string{"2026-11-20"}, true}, {"yesterday", []string{"2026-11-19"}, false},
		{"earliest first", []string{"2026-11-19", "2026-11-20", "invalid"}, false},
		{"earliest last", []string{"invalid", "2026-11-20", "2026-11-19"}, false},
		{"valid before invalid", []string{"2026-11-20", "invalid"}, true},
		{"valid after invalid", []string{"invalid", "2026-11-20"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fs []correlate.Finding
			for i, d := range tc.dates {
				pkg := "linux"
				if i%2 == 1 {
					pkg = "linux-signed"
				}
				fs = append(fs, fnd("CVE-SYNTHETIC-1000", pkg, "high", correlate.VulnerableNoFix, correlate.RemediationUnknown, d))
			}
			res := score.Score(correlate.Result{Findings: fs, Assessable: true})
			out := render(t, res, fs, Options{Width: 80, Now: now, Recent: 3 * time.Hour, RecentLabel: "3h"})
			_, list, _ := strings.Cut(out, "Findings disclosed")
			if strings.Contains(list, "CVE-SYNTHETIC-1000") != tc.shown {
				t.Fatalf("unexpected list: %s", list)
			}
		})
	}
}

func renderWithKernels(t *testing.T, res score.Result, fs []correlate.Finding, imgs []correlate.NonRunningKernelImage, o Options) string {
	t.Helper()
	var b bytes.Buffer
	if err := Summary(&b, res, fs, imgs, o); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Non-running kernel images are shown as an informational line only: no score,
// no exposure, and collapsed to a count when there are many.
func TestOtherInstalledKernelImages(t *testing.T) {
	fs, res := sample()

	// None: no section at all.
	if out := renderWithKernels(t, res, fs, nil, Options{Width: 80, Now: now}); strings.Contains(out, "Other installed kernel images") {
		t.Fatalf("empty list must not print the section:\n%s", out)
	}

	// A single non-running image is named, under its source package/version.
	one := []correlate.NonRunningKernelImage{{BinaryPackage: "linux-image-6.8.0-147-generic", SourcePackage: "linux-signed", SourceVersion: "6.8.0-147.147"}}
	out := renderWithKernels(t, res, fs, one, Options{Width: 80, Now: now})
	for _, want := range []string{"Other installed kernel images (not scored)", "linux-image-6.8.0-147-generic", "source linux-signed 6.8.0-147.147", "only the running kernel image is scored"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}

	// Many images collapse after a few lines.
	var many []correlate.NonRunningKernelImage
	for i := 0; i < 6; i++ {
		many = append(many, correlate.NonRunningKernelImage{BinaryPackage: fmt.Sprintf("linux-image-6.8.0-%d-generic", 140+i), SourcePackage: "linux-signed", SourceVersion: fmt.Sprintf("6.8.0-%d.%d", 140+i, 140+i)})
	}
	out = renderWithKernels(t, res, fs, many, Options{Width: 80, Now: now})
	if !strings.Contains(out, "... and 3 more") {
		t.Errorf("many images should collapse to a count:\n%s", out)
	}
	// The line is informational: it carries no exposure/score vocabulary.
	section := out[strings.Index(out, "Other installed kernel images"):]
	if i := strings.Index(section, "Why this score"); i >= 0 {
		section = section[:i]
	}
	for _, bad := range []string{"VULNERABLE", "/ 100", "pts"} {
		if strings.Contains(section, bad) {
			t.Errorf("informational section leaked scoring vocabulary %q:\n%s", bad, section)
		}
	}
}

func TestRecentLimitAndUnavailable(t *testing.T) {
	var fs []correlate.Finding
	for i := 0; i < 20; i++ {
		fs = append(fs, fnd(fmt.Sprintf("CVE-SYNTHETIC-%04d", i), fmt.Sprintf("pkg-%d", i), "high", correlate.VulnerableNoFix, correlate.RemediationUnknown, "2026-11-20"))
	}
	res := score.Score(correlate.Result{Findings: fs, Assessable: true})
	opts := Options{Width: 80, Now: now, Recent: 3 * time.Hour, RecentLabel: "3h"}
	out := render(t, res, fs, opts)
	if !strings.Contains(out, "showing 5 of 20") || !strings.Contains(out, "... and 15 more") {
		t.Fatal(out)
	}
	res.Unavailable = true
	out = render(t, res, fs, opts)
	if strings.Contains(out, "score above is unchanged") {
		t.Fatal(out)
	}
}

// All package names, identifiers and versions here are synthetic.
func TestMergedActionsAndCommand(t *testing.T) {
	fs := []correlate.Finding{
		fnd("CVE-SYNTHETIC-0001", "pkg-db", "high", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT, ""),
		fnd("CVE-SYNTHETIC-0002", "pkg-db", "high", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT, ""),
		fnd("CVE-SYNTHETIC-0001", "pkg-db", "high", correlate.VulnerableFixAvailable, correlate.RemediationAvailableAPT, ""),
	}
	fs[0].FixedVersion = "17.11-1"
	fs[1].FixedVersion = "17.11-1"
	fs[2].FixedVersion = "17.12-1"
	res := score.Score(correlate.Result{Findings: fs, Assessable: true})
	out := render(t, res, fs, Options{Width: 120, Distro: "debian"})
	if !strings.Contains(out, "pkg-db: 2 CVEs, update to 17.12-1 or newer") || !strings.Contains(out, "sudo apt update && sudo apt upgrade") {
		t.Fatal(out)
	}
	if strings.Contains(render(t, res, fs, Options{Width: 120, Distro: "other"}), "sudo apt") {
		t.Fatal("command on unknown distro")
	}
	res.Actions = nil
	if strings.Contains(render(t, res, fs, Options{Width: 120, Distro: "debian"}), "sudo apt") {
		t.Fatal("command without actions")
	}
}

// The package names, IDs, versions and counts in this test are synthetic.
func TestCompactViewSyntheticRegression(t *testing.T) {
	fs, res := sample()
	ids := func(start, n int) []string {
		var out []string
		for i := start; i < start+n; i++ {
			out = append(out, fmt.Sprintf("CVE-SYNTHETIC-%04d", i))
		}
		return out
	}
	res.Actions = []score.Action{
		{Component: "postgresql-17", Status: string(correlate.RemediationAvailableAPT), FixedVersion: "17.12-0+deb13u1", CVEIDs: ids(0, 47), CVEs: 47},
		{Component: "postgresql-17", Status: string(correlate.RemediationAvailableAPT), FixedVersion: "17.11-0+deb13u1", CVEIDs: ids(20, 27), CVEs: 27},
		{Component: "linux", Findings: 1, Status: string(correlate.RemediationUnknown)},
	}
	for _, distro := range []string{"debian", "ubuntu"} {
		out := render(t, res, fs, Options{Width: 120, Distro: distro})
		for _, want := range []string{"sudo apt update && sudo apt upgrade", "postgresql-17: 47 CVEs, update to 17.12-0+deb13u1 or newer", "linux: 1 finding, no fixed version known yet", "\n\n  Priority packages"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q:\n%s", distro, want, out)
			}
		}
		if strings.Count(out, "postgresql-17:") != 1 {
			t.Fatal(out)
		}
	}
	for _, distro := range []string{"", "other"} {
		out := render(t, res, fs, Options{Width: 120, Distro: distro})
		if strings.Contains(out, "sudo apt") || (distro == "" && !strings.Contains(out, "Check for available updates with your system package manager.")) {
			t.Fatal(out)
		}
	}
	for _, rich := range []bool{false, true} {
		out := render(t, res, fs, Options{Width: 120, Color: rich})
		for _, icon := range []string{"◆", "⚒", "☷", "●"} {
			if strings.Contains(out, icon) != rich {
				t.Errorf("rich=%v icon %s: %s", rich, icon, out)
			}
		}
		if strings.Contains(out, "\x1b") != rich {
			t.Fatal(out)
		}
	}
}

// All generated records are synthetic.
func TestCompactLargeAndAlignment(t *testing.T) {
	var fs []correlate.Finding
	for i := 0; i < 1006; i++ {
		priority := "low"
		switch {
		case i < 64:
			priority = "critical"
		case i < 450:
			priority = "high"
		case i < 839:
			priority = "medium"
		}
		fs = append(fs, fnd(fmt.Sprintf("CVE-SYNTHETIC-%04d", i), fmt.Sprintf("pkg-%d", i), priority, correlate.VulnerableNoFix, correlate.RemediationUnknown, ""))
	}
	fs[0].CVE = "TEMP-0841856-B18BAF"
	res := score.Score(correlate.Result{Findings: fs, Assessable: true})
	for i := 0; i < 237; i++ {
		res.Informational = append(res.Informational, score.InformationalFinding{CVE: fmt.Sprintf("CVE-SYNTHETIC-%04d", i)})
	}
	for _, rich := range []bool{false, true} {
		out := render(t, res, fs, Options{Width: 120, Color: rich})
		if n := strings.Count(out, "\n"); n > 45 {
			t.Fatalf("%d lines: %s", n, out)
		}
		if !strings.Contains(out, "237 low-priority Debian notes") || strings.Contains(out, "Informational (") {
			t.Fatal(out)
		}
		clean := ansi.ReplaceAllString(out, "")
		lines := strings.Split(clean, "\n")
		column := -1
		checked := 0
		for _, line := range lines {
			if strings.Contains(line, "TEMP-0841856-B18BAF") || strings.Contains(line, "CVE-SYNTHETIC-") {
				if !strings.Contains(line, "vulnerable no fix") {
					continue
				}
				idx := strings.Index(line, "pkg-")
				if column < 0 {
					column = idx
				}
				if idx != column {
					t.Fatalf("misaligned: %q", line)
				}
				checked++
			}
		}
		if checked < 2 {
			t.Fatal("missing rows")
		}
	}
	if out := render(t, res, fs, Options{Width: 120, Detailed: true}); !strings.Contains(out, "Informational (237, not scored)") {
		t.Fatal(out)
	}
}

// All identifiers and versions in this test are synthetic.
func TestMixedActionEvidenceAndKernelABIs(t *testing.T) {
	res := score.Result{Actions: []score.Action{
		{Component: "pkg", Status: string(correlate.RemediationAvailableAPT), FixedVersion: "2.0-1", CVEs: 1, CVEIDs: []string{"CVE-SYNTHETIC-0001"}},
		{Component: "pkg", Status: string(correlate.RemediationUnknown), CVEs: 1, CVEIDs: []string{"CVE-SYNTHETIC-0002"}},
		{Component: "linux", FixedKernelABI: "6.8.0-100", CVEs: 1, CVEIDs: []string{"CVE-SYNTHETIC-0003"}},
		{Component: "linux", FixedKernelABI: "6.8.0-200", CVEs: 1, CVEIDs: []string{"CVE-SYNTHETIC-0004"}},
	}}
	out := render(t, res, nil, Options{Width: 200, Detailed: true, Distro: "debian"})
	for _, want := range []string{"pkg: 1 CVE fixed by updating to 2.0-1 or newer, 1 with no fix known yet", "kernel ABI 6.8.0-100", "kernel ABI 6.8.0-200", "fix path not verified", "fix available through apt"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q: %s", want, out)
		}
	}
	for _, bad := range denylist {
		if strings.Contains(strings.ToLower(out), bad) {
			t.Errorf("output contains prohibited language: %q", bad)
		}
	}
	if strings.Count(out, "linux: 1 CVE") != 2 {
		t.Fatal(out)
	}
}

// The finding and identifier are synthetic.
func TestExposureDoesNotProduceRemediationCommand(t *testing.T) {
	fs := []correlate.Finding{fnd("CVE-SYNTHETIC-0010", "pkg", "high", correlate.VulnerableFixAvailable, correlate.RemediationUnknown, "")}
	res := score.Score(correlate.Result{Findings: fs, Assessable: true})
	res.Actions = nil
	out := render(t, res, fs, Options{Width: 120, Distro: "debian"})
	if strings.Contains(out, "sudo apt") || !strings.Contains(out, "the vendor lists a fix") {
		t.Fatal(out)
	}
}

// act builds a single-status remediation action. Every identifier here is
// synthetic.
func act(pkg string, st correlate.RemediationStatus, fixed string, ids ...string) score.Action {
	return score.Action{Component: pkg, Status: string(st), FixedVersion: fixed, CVEIDs: ids, CVEs: len(ids)}
}

// A known fixed version must not imply "update to V" unless the remediation
// status is AVAILABLE_APT; other statuses note the distro-listed fix without
// prescribing an update. All identifiers and versions are synthetic.
func TestFixEvidenceStatusGating(t *testing.T) {
	cases := []struct {
		name     string
		action   score.Action
		want     string
		unwanted []string
	}{
		{"apt", act("pkg-a", correlate.RemediationAvailableAPT, "2.0-1", "CVE-SYNTHETIC-0001"),
			"pkg-a: 1 CVE, update to 2.0-1 or newer", nil},
		{"unknown-fixed", act("pkg-b", correlate.RemediationUnknown, "2.0-1", "CVE-SYNTHETIC-0002"),
			"pkg-b: 1 CVE, distro lists a fix in package version 2.0-1 (not confirmed for this system's repositories)", []string{"update to", "fixable"}},
		{"no-verified-path", act("pkg-c", correlate.RemediationNoVerifiedPath, "2.0-1", "CVE-SYNTHETIC-0003"),
			"pkg-c: 1 CVE, distro lists a fix in package version 2.0-1 (not confirmed for this system's repositories)", []string{"update to", "fixable"}},
		{"pro", act("pkg-d", correlate.RemediationRequiresPro, "2.0-1", "CVE-SYNTHETIC-0004"),
			"pkg-d: 1 CVE, distro lists a fix in package version 2.0-1 (fix needs Ubuntu Pro)", []string{"update to", "fixable"}},
		{"not-enabled", act("pkg-e", correlate.RemediationPublishedNotEnabled, "2.0-1", "CVE-SYNTHETIC-0005"),
			"pkg-e: 1 CVE, distro lists a fix in package version 2.0-1 (fix published but not enabled on this system)", []string{"update to", "fixable"}},
		{"no-fix", act("pkg-f", correlate.RemediationUnknown, "", "CVE-SYNTHETIC-0006"),
			"pkg-f: 1 CVE, no fixed version known yet", []string{"update to", "fixable"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := score.Result{Actions: []score.Action{tc.action}}
			out := render(t, res, nil, Options{Width: 200})
			if !strings.Contains(out, tc.want) {
				t.Fatalf("missing %q:\n%s", tc.want, out)
			}
			for _, bad := range tc.unwanted {
				if strings.Contains(out, bad) {
					t.Fatalf("contains %q:\n%s", bad, out)
				}
			}
			assertPassesDenylist(t, out)
		})
	}
}

// assertPassesDenylist fails the test if any denylisted word appears in out.
func assertPassesDenylist(t *testing.T, out string) {
	t.Helper()
	low := strings.ToLower(out)
	for _, bad := range denylist {
		if strings.Contains(low, bad) {
			t.Fatalf("output contains %q:\n%s", bad, out)
		}
	}
}

// Mixed evidence in one package reports a count per kind when derivable and
// never claims a version fixes CVEs outside its group. Synthetic data.
func TestMixedFixEvidencePerKind(t *testing.T) {
	res := score.Result{Actions: []score.Action{
		act("pkg", correlate.RemediationAvailableAPT, "3.0-1", "CVE-SYNTHETIC-0001", "CVE-SYNTHETIC-0002"),
		act("pkg", correlate.RemediationNoVerifiedPath, "4.0-1", "CVE-SYNTHETIC-0003"),
		act("pkg", correlate.RemediationUnknown, "", "CVE-SYNTHETIC-0004", "CVE-SYNTHETIC-0005", "CVE-SYNTHETIC-0006"),
	}}
	out := render(t, res, nil, Options{Width: 200})
	want := "pkg: 2 CVEs fixed by updating to 3.0-1 or newer, 1 with a distro-listed fix (not confirmed here), 3 with no fix known yet"
	if !strings.Contains(out, want) {
		t.Fatalf("missing %q:\n%s", want, out)
	}
	if strings.Contains(out, "fixable") {
		t.Fatalf("contains \"fixable\":\n%s", out)
	}
	assertPassesDenylist(t, out)
}

// A mixed-evidence clause for a non-apt kind must not carry a package version:
// kindVer holds the maximum FixedVersion across the kind's actions, so printing
// it would attribute a higher version to CVEs that listed a lower one. Here two
// unverified actions list different versions; the clause mentions neither.
// Synthetic data.
func TestMixedFixEvidenceNoVersionForUnverified(t *testing.T) {
	res := score.Result{Actions: []score.Action{
		act("pkg", correlate.RemediationAvailableAPT, "3.0-1", "CVE-SYNTHETIC-0001"),
		act("pkg", correlate.RemediationNoVerifiedPath, "4.0-1", "CVE-SYNTHETIC-0002"),
		act("pkg", correlate.RemediationNoVerifiedPath, "9.0-1", "CVE-SYNTHETIC-0003"),
	}}
	out := render(t, res, nil, Options{Width: 200})
	want := "pkg: 1 CVE fixed by updating to 3.0-1 or newer, 2 with a distro-listed fix (not confirmed here)"
	if !strings.Contains(out, want) {
		t.Fatalf("missing %q:\n%s", want, out)
	}
	for _, bad := range []string{"9.0-1", "4.0-1", "package version"} {
		if strings.Contains(out, bad) {
			t.Fatalf("unverified clause mentions %q:\n%s", bad, out)
		}
	}
	assertPassesDenylist(t, out)
}

// When CVE IDs do not enumerate the grouped CVEs, the mixed line stays
// qualitative rather than inventing per-kind counts. Synthetic data.
func TestMixedFixEvidenceQualitative(t *testing.T) {
	res := score.Result{Actions: []score.Action{
		{Component: "pkg", Status: string(correlate.RemediationAvailableAPT), FixedVersion: "3.0-1", CVEs: 10},
		{Component: "pkg", Status: string(correlate.RemediationUnknown), CVEs: 5},
	}}
	out := render(t, res, nil, Options{Width: 200})
	for _, want := range []string{"pkg: CVEs (exact total unknown)", "some fixed by updating to 3.0-1 or newer", "some with no fix known yet"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "update to") || strings.Contains(out, "fixable") {
		t.Fatalf("overclaims a fix:\n%s", out)
	}
	assertPassesDenylist(t, out)
}

// With remediation records but none reachable through apt, the command is
// still offered on Debian/Ubuntu, under an honest qualifier. Synthetic data.
func TestAptCommandGatingWithoutAvailableAPT(t *testing.T) {
	res := score.Result{Actions: []score.Action{
		act("pkg", correlate.RemediationNoVerifiedPath, "2.0-1", "CVE-SYNTHETIC-0001"),
	}}
	for _, distro := range []string{"debian", "ubuntu"} {
		out := render(t, res, nil, Options{Width: 200, Distro: distro})
		if !strings.Contains(out, "Updates may help, but a fix is not confirmed for this system's repositories:") ||
			!strings.Contains(out, "sudo apt update && sudo apt upgrade") {
			t.Fatalf("%s: %s", distro, out)
		}
		if strings.Contains(out, "For packages with available fixes") {
			t.Fatalf("%s claims an available fix: %s", distro, out)
		}
	}
	// Non-apt distros get no command at all.
	if out := render(t, res, nil, Options{Width: 200, Distro: "other"}); strings.Contains(out, "sudo apt") {
		t.Fatalf("command on unknown distro: %s", out)
	}
}

// --detailed keeps the technical per-action status text alongside the plain
// line. Synthetic data.
func TestDetailedKeepsStatusText(t *testing.T) {
	res := score.Result{Actions: []score.Action{
		act("pkg", correlate.RemediationRequiresPro, "2.0-1", "CVE-SYNTHETIC-0001"),
	}}
	out := render(t, res, nil, Options{Width: 200, Detailed: true})
	for _, want := range []string{"distro lists a fix in package version 2.0-1 (fix needs Ubuntu Pro)", "fix requires Ubuntu Pro"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
}

// All identifiers in this test are synthetic.
func TestSummaryLimitsAndCompleteView(t *testing.T) {
	var fs []correlate.Finding
	for i := 0; i < 100; i++ {
		fs = append(fs, fnd(fmt.Sprintf("CVE-SYNTHETIC-%04d", i), fmt.Sprintf("pkg-%03d", i), "high", correlate.VulnerableNoFix, correlate.RemediationUnknown, "2026-11-20"))
	}
	res := score.Score(correlate.Result{Findings: fs, Assessable: true})
	res.Actions = nil
	for i := 0; i < 20; i++ {
		res.Actions = append(res.Actions, score.Action{Component: fmt.Sprintf("action-%02d", i), Findings: 1})
	}
	for i := 0; i < 30; i++ {
		res.Informational = append(res.Informational, score.InformationalFinding{CVE: fmt.Sprintf("CVE-SYNTHETIC-INFO-%02d", i)})
	}
	res.Notes = []string{"Incomplete data at /home/example/.cache/hfai/nvd/file.json. Further details.", "Second note", "Third note", "Fourth note", "Fifth note"}
	var imgs []correlate.NonRunningKernelImage
	for i := 0; i < 5; i++ {
		imgs = append(imgs, correlate.NonRunningKernelImage{BinaryPackage: fmt.Sprintf("kernel-%d", i)})
	}
	compact := render(t, res, fs, Options{Width: 120})
	if strings.Count(compact, "\n") > 45 || !strings.Contains(compact, "Showing the top items only. Run hfai --detailed for the full list.") || strings.Contains(compact, "/home/example") || !strings.Contains(compact, "(+3 more in --detailed)") {
		t.Fatal(compact)
	}
	assertPassesDenylist(t, compact)
	detailed := renderWithKernels(t, res, fs, imgs, Options{Width: 120, Detailed: true})
	assertPassesDenylist(t, detailed)
	for _, want := range []string{"CVE-SYNTHETIC-0099", "action-19", "CVE-SYNTHETIC-INFO-29", "Fifth note", "/home/example/.cache/hfai/nvd/file.json", "kernel-4"} {
		if !strings.Contains(detailed, want) {
			t.Fatalf("missing %q in %s", want, detailed)
		}
	}
	if strings.Contains(detailed, "... and ") || strings.Contains(detailed, "Showing the top items only") {
		t.Fatal(detailed)
	}
	clean := render(t, score.Result{}, nil, Options{Width: 80})
	if strings.Contains(clean, "Showing the top items only") {
		t.Fatal(clean)
	}
	narrow := renderWithKernels(t, res, fs, imgs, Options{Width: 40})
	if !strings.Contains(narrow, "Showing the top items only. Run hfai") || !strings.Contains(narrow, "--detailed for the full list.") {
		t.Fatal(narrow)
	}
}

// The note and cache path are synthetic.
func TestCompactNoteKeepsRecoveryGuidance(t *testing.T) {
	note := "NVD overlay unreadable (open /home/u/.cache/hfai/nvd/gen-1/x.json: no such file). Cached severity is unavailable. Run 'hfai update --full' to rebuild it."
	res := score.Result{Notes: []string{note, "Second note", "Third note"}}
	compact := render(t, res, nil, Options{Width: 200})
	assertPassesDenylist(t, compact)
	for _, want := range []string{"x.json", "Run 'hfai update --full' to rebuild it.", "(+1 more in --detailed)"} {
		if !strings.Contains(compact, want) {
			t.Fatalf("missing %q in %s", want, compact)
		}
	}
	for _, unwanted := range []string{"/home/u", "Cached severity is unavailable"} {
		if strings.Contains(compact, unwanted) {
			t.Fatalf("unexpected %q in %s", unwanted, compact)
		}
	}
	detailed := render(t, res, nil, Options{Width: 200, Detailed: true})
	assertPassesDenylist(t, detailed)
	if !strings.Contains(detailed, note) {
		t.Fatalf("missing full note in %s", detailed)
	}
}

func TestDynamicTextControls(t *testing.T) {
	value := "First\rsecond \x1b[31mred\x00 text\nnext \u0085end café"
	res := score.Result{Notes: []string{value}, Notices: []string{value}, Gaps: []string{value}}
	for _, detailed := range []bool{false, true} {
		for _, color := range []bool{false, true} {
			out := render(t, res, nil, Options{Width: 200, Detailed: detailed, Color: color})
			assertPassesDenylist(t, out)
			plain := out
			for _, code := range []string{colorReset, colorDim, colorBold, colorLow, colorModerate, colorHigh, colorCritical} {
				plain = strings.ReplaceAll(plain, code, "")
			}
			if strings.ContainsAny(plain, "\r\x1b\x00\u0085") || strings.Count(plain, "First second [31mred text next end café") != 3 {
				t.Fatalf("unsafe or missing text (detailed=%t color=%t): %q", detailed, color, out)
			}
		}
	}
}

// The note and cache path are synthetic.
func TestCompactLaterRecoveryGuidance(t *testing.T) {
	note := "NVD overlay unreadable (open /home/u/.cache/hfai/nvd/gen-1/x.json: no such file). Cached severity is unavailable. Run 'hfai update --full' to rebuild it."
	res := score.Result{Notes: []string{"First note", "Second note", "Third note", note, "Fifth note"}}
	out := render(t, res, nil, Options{Width: 200})
	assertPassesDenylist(t, out)
	for _, want := range []string{"NVD overlay unreadable (open x.json: no such file).", "Run 'hfai update --full' to rebuild it.", "(+2 more in --detailed)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
	for _, unwanted := range []string{"/home/u", "Cached severity is unavailable"} {
		if strings.Contains(out, unwanted) {
			t.Fatalf("unexpected %q in %s", unwanted, out)
		}
	}
	detailed := render(t, res, nil, Options{Width: 200, Detailed: true})
	assertPassesDenylist(t, detailed)
	if !strings.Contains(detailed, note) {
		t.Fatalf("missing full note in %s", detailed)
	}
}
