// Package render prints the terminal summary of a scan: score, level,
// verdict, counts, the explanation of the score, remediation actions and the
// findings, with NO_COLOR and width handling and an optional --recent view
// filter.
package render

import (
	"fmt"
	version "github.com/knqyf263/go-deb-version"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/score"
)

// Options controls the output.
type Options struct {
	Detailed bool
	Distro   string
	// Color enables ANSI colors. Callers set it from NO_COLOR and the terminal.
	Color bool
	// Width is the terminal width; values below 40 fall back to 80.
	Width int
	// Recent, when positive, restricts the findings list to CVEs disclosed
	// within that window before Now. Date-only values are eligible if any part
	// of their UTC day falls within the window. It is a view filter: it never changes
	// the score, level or explanation.
	Recent time.Duration
	// RecentLabel is how the window was written ("7d"), for the header.
	RecentLabel string
	// Now is the reference time for Recent.
	Now time.Time
	// MaxFindings bounds the findings list; 0 selects the view default.
	MaxFindings int
}

const defaultWidth = 80

// Level colors: muted, as the share card (docs/handoff.md §Design rules).
const (
	colorReset    = "\x1b[0m"
	colorDim      = "\x1b[2m"
	colorBold     = "\x1b[1m"
	colorLow      = "\x1b[38;2;111;207;138m" // #6FCF8A
	colorModerate = "\x1b[38;2;227;199;102m" // #E3C766
	colorHigh     = "\x1b[38;2;227;154;92m"  // #E39A5C
	colorCritical = "\x1b[38;2;227;107;119m" // #E36B77
)

type writer struct {
	w         io.Writer
	color     bool
	width     int
	err       error
	truncated bool
}

func (p *writer) printf(format string, args ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, args...)
	}
}

func (p *writer) paint(code, s string) string {
	if !p.color || s == "" {
		return s
	}
	return code + s + colorReset
}

// printWrapped writes s wrapped to the width, indenting continuation lines
// two spaces deeper than indent so they read as part of the same entry
// instead of a new one. A line that already fits is left untouched.
func (p *writer) printWrapped(indent, s string) {
	lines := wrap(s, p.width-utf8.RuneCountInString(indent))
	hang := indent + "  "
	if len(lines) > 1 {
		lines = wrap(s, p.width-utf8.RuneCountInString(hang))
	}
	for i, l := range lines {
		if i == 0 {
			p.printf("%s%s\n", indent, l)
		} else {
			p.printf("%s%s\n", hang, l)
		}
	}
}

func levelColor(level string) string {
	switch level {
	case score.LevelCritical:
		return colorCritical
	case score.LevelHigh:
		return colorHigh
	case score.LevelModerate, "MEDIUM":
		return colorModerate
	default:
		return colorLow
	}
}

// Summary writes the terminal summary. findings are the correlation findings
// the result was scored from; they supply disclosure dates for --recent.
// nonRunningKernels are installed kernel images other than the running one;
// they are shown as an informational line only and never contribute to the
// score (docs/scoring.md §Running kernel is the only scored kernel image). They
// are passed separately, not through the persisted score.Result, so this host
// inventory detail never reaches the share card.
func Summary(w io.Writer, res score.Result, findings []correlate.Finding, nonRunningKernels []correlate.NonRunningKernelImage, opts Options) error {
	width := opts.Width
	if width < 40 {
		width = defaultWidth
	}
	p := &writer{w: w, color: opts.Color, width: width}

	p.printf("%s\n\n", p.paint(colorBold, "HFAI — CVE security check"))

	if res.Unavailable {
		p.printf("Risk score: %s\n", p.paint(colorBold, "not available"))
	} else {
		dot := ""
		if p.color {
			dot = p.paint(levelColor(res.Level), "●") + " "
		}
		p.printf("Risk score: %s / 100  %s%s\n", p.paint(colorBold, fmt.Sprint(res.Score)), dot, p.paint(levelColor(res.Level), res.Level))
	}
	p.printf("Confidence: %s\n", res.Confidence)
	if !res.Unavailable {
		p.printf("%s   %s   %s\n", p.paint(colorCritical, fmt.Sprintf("Critical %d", res.Counts.Critical)), p.paint(colorHigh, fmt.Sprintf("High %d", res.Counts.High)), p.paint(colorModerate, fmt.Sprintf("Medium %d", res.Counts.Medium)))
	}
	p.printf("\n")
	for _, line := range wrap(res.Verdict, width-2) {
		p.printf("  %s\n", line)
	}

	if len(res.Notices) > 0 {
		p.printf("\n%s\n", p.paint(colorBold, "Notices"))
		for _, n := range res.Notices {
			for i, line := range wrap(cleanText(n), width-4) {
				p.printf("  %s%s\n", bullet(i), line)
			}
		}
	}

	if len(res.Gaps) > 0 {
		p.printf("\n%s\n", p.paint(colorBold, "Could not assess"))
		for _, g := range res.Gaps {
			for i, line := range wrap(cleanText(g), width-4) {
				p.printf("  %s%s\n", bullet(i), line)
			}
		}
	}
	if len(res.Notes) > 0 {
		p.printf("\n%s\n", p.paint(colorBold, "Data quality"))
		hidden := 0
		for i, n := range res.Notes {
			n = cleanText(n)
			if !opts.Detailed {
				hiddenNote := i >= 2
				sentences := strings.Split(n, ". ")
				if hiddenNote && !strings.Contains(n, "hfai update") && !strings.Contains(n, "--full") {
					hidden++
					p.truncated = true
					continue
				}
				var kept []string
				for i, sentence := range sentences {
					if i != 0 && !strings.Contains(sentence, "hfai update") && !strings.Contains(sentence, "--full") {
						p.truncated = true
						continue
					}
					if i < len(sentences)-1 {
						sentence += "."
					}
					kept = append(kept, sentence)
				}
				short := strings.Join(kept, " ")
				if short == "" && hiddenNote {
					hidden++
					continue
				}
				n = notePath.ReplaceAllStringFunc(short, func(path string) string { return filepath.Base(path) })
				if n != short {
					p.truncated = true
				}
			}
			for i, line := range wrap(n, width-4) {
				p.printf("  %s%s\n", bullet(i), line)
			}
		}
		if hidden > 0 {
			p.printf("  (+%d more in --detailed)\n", hidden)
			p.truncated = true
		}
	}

	otherKernels(p, nonRunningKernels, opts.Detailed)

	if !res.Unavailable {
		if opts.Detailed {
			explain(p, res)
		} else {
			explainSimple(p, res)
		}
	}
	actions(p, res, opts)
	findingsList(p, res, findings, opts)
	informationalFindings(p, res, opts)
	if p.truncated {
		p.printf("\n")
		p.printWrapped("", "Showing the top items only. Run hfai --detailed for the full list.")
	}
	return p.err
}

var notePath = regexp.MustCompile(`/(?:[^\s/]+/)+[^\s]+`)

func cleanText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// informationalFindings lists the Debian "unimportant" findings scored at zero
// weight (§5.3). They do not contribute to the score, but they are shown here
// with their real exposure state so they never silently disappear or read as
// clean.
func informationalFindings(p *writer, res score.Result, opts Options) {
	if len(res.Informational) == 0 {
		return
	}
	if !opts.Detailed {
		p.truncated = true
		p.printf("\n%s\n", p.paint(colorDim, fmt.Sprintf("%d low-priority Debian notes are not scored; see --detailed", len(res.Informational))))
		return
	}
	p.printf("\n%s\n", p.paint(colorBold, fmt.Sprintf("Informational (%d, not scored)", len(res.Informational))))
	for _, l := range wrap("marked unimportant by Debian; shown with their real exposure, not counted toward the score", p.width-2) {
		p.printf("  %s\n", p.paint(colorDim, l))
	}
	for _, inf := range res.Informational {
		cve := inf.CVE
		if cve == "" {
			cve = "(no CVE)"
		}
		pri := inf.Priority
		if pri == "" {
			pri = "no priority"
		}
		line := fmt.Sprintf("%-*s %-18s %-24s %s", idWidthInfo(res.Informational), cve, inf.Component, strings.ToLower(strings.ReplaceAll(inf.Exposure, "_", " ")), pri)
		p.printWrapped("  ", line)
	}
}

// otherKernels lists installed kernel images other than the running one. Only
// the running kernel image is scored (docs/scoring.md §Running kernel is the
// only scored kernel image); these are shown for transparency, with no score or
// exposure, and collapsed to a count when there are many.
func otherKernels(p *writer, imgs []correlate.NonRunningKernelImage, detailed bool) {
	if len(imgs) == 0 {
		return
	}
	p.printf("\n%s\n", p.paint(colorBold, "Other installed kernel images (not scored)"))
	const maxShown = 3
	for i, img := range imgs {
		if !detailed && i == maxShown {
			p.truncated = true
			p.printf("  %s\n", p.paint(colorDim, fmt.Sprintf("... and %d more", len(imgs)-maxShown)))
			break
		}
		name := img.BinaryPackage
		if name == "" {
			name = img.SourcePackage
		}
		p.printWrapped("  ", fmt.Sprintf("%s (source %s %s)", name, img.SourcePackage, img.SourceVersion))
	}
	p.printf("  %s\n", p.paint(colorDim, "only the running kernel image is scored"))
}

func bullet(i int) string {
	if i == 0 {
		return "- "
	}
	return "  "
}

// explain prints the ranked contributions behind the score (steps 4-6).
func explain(p *writer, res score.Result) {
	e := res.Explain
	p.printf("\n%s\n", p.paint(colorBold, "Why this score"))
	shown := 0
	for _, c := range e.Contributions {
		if !c.Ranked || c.Rank > 5 {
			continue
		}
		shown++
		cve := c.CVE
		if cve == "" {
			cve = "(no CVE)"
		}
		line := fmt.Sprintf("#%d %s  %s  %s  %.1f pts x %d%% = %.1f", c.Rank, c.Component, cve, strings.ToLower(strings.ReplaceAll(c.Exposure, "_", " ")), c.Points, c.WeightPercent, c.Weighted)
		p.printWrapped("  ", line)
		var mods []string
		baseSource := c.BaseSource
		if c.CVSSSource == "nvd" && c.CVSS != nil && c.BaseSource == "cvss" {
			baseSource = fmt.Sprintf("NVD CVSS %s %.1f", c.CVSSVersion, *c.CVSS)
		}
		mods = append(mods, fmt.Sprintf("base %d (%s)", c.Base, baseSource))
		if c.KEVPercent != 100 {
			mods = append(mods, "known exploited x2.0")
		}
		if c.RemediationPercent != 100 {
			mods = append(mods, fmt.Sprintf("remediation x%.2f", float64(c.RemediationPercent)/100))
		}
		if c.RebootPercent != 100 {
			mods = append(mods, "reboot pending x1.05")
		}
		if c.NoFixPercent != 100 {
			mods = append(mods, "no fix yet x0.25")
		}
		if c.Capped {
			mods = append(mods, "capped at 60")
		}
		p.printWrapped("      ", strings.Join(mods, ", "))
	}
	if shown == 0 {
		p.printf("  No exposed findings contribute to the score.\n")
	}
	if e.Tail.Count > 0 {
		capped := ""
		if e.Tail.Capped {
			capped = " (capped)"
		}
		p.printf("  + %d more packages in the tail: %.1f pts%s\n", e.Tail.Count, e.Tail.Points, capped)
	}
	line := fmt.Sprintf("Raw score %d", e.Raw)
	if e.KEVFloor != nil {
		line += fmt.Sprintf("; known-exploited floor raises it to %d (%s in %s)", e.KEVFloor.Floor, e.KEVFloor.CVE, e.KEVFloor.Component)
	}
	if e.EOLFloor != nil {
		line += fmt.Sprintf("; unsupported-release floor raises it to %d", e.EOLFloor.Floor)
	}
	for _, l := range wrap(line, p.width-2) {
		p.printf("  %s\n", l)
	}
}

func (p *writer) icon(rich, plain string) string {
	if p.color {
		return rich
	}
	return plain
}

func explainSimple(p *writer, res score.Result) {
	p.printf("\n%s%s\n", p.icon("◆ ", ""), p.paint(colorBold, "Why this score"))
	shown := 0
	for _, c := range res.Explain.Contributions {
		if !c.Ranked || c.Rank > 5 {
			continue
		}
		shown++
		severity := strings.ToLower(c.Priority)
		if severity == "" {
			switch {
			case c.Base >= 55:
				severity = "critical"
			case c.Base >= 35:
				severity = "high"
			case c.Base >= 15:
				severity = "medium"
			case c.BaseSource == "uncertainty floor":
				severity = "unknown"
			default:
				severity = "low"
			}
		}
		exploited := ""
		if c.KEVPercent > 100 {
			exploited = "actively exploited"
		}
		fix := "fix status unknown"
		switch c.Exposure {
		case string(correlate.VulnerableNoFix), string(correlate.IgnoredNoFix):
			fix = "the vendor lists no fix yet"
		case string(correlate.VulnerableFixAvailable):
			fix = "the vendor lists a fix"
		}
		cve := c.CVE
		if cve == "" {
			cve = "no CVE yet"
		}
		component := c.Component
		if c.CVE == "" && component == "linux" {
			component = "the running kernel"
		}
		if exploited != "" {
			exploited += ", "
		}
		p.printWrapped("  ", fmt.Sprintf("%d. %s (%s): %s severity, %s%s", c.Rank, component, cve, severity, exploited, fix))
	}
	if shown == 0 {
		p.printf("  No exposed findings contribute to the score.\n")
	}
	if res.Explain.Tail.Count > 0 {
		p.truncated = true
		p.printf("  and %d more packages add to the score\n", res.Explain.Tail.Count)
	}
}

// Fix-evidence kinds, ordered (and valued) from the strongest actionable
// claim to the weakest. A known fixed version alone is never enough to say
// "update to V"; only an AVAILABLE_APT action confirms the fix is reachable on
// this host. The values double as a precedence for a CVE that appears under
// more than one kind: the weakest (highest-valued, most honest) kind wins so
// we never overclaim a fix.
const (
	kindApt        = iota // AVAILABLE_APT with a known fixed version
	kindPro               // REQUIRES_PRO with a known fixed version
	kindNotEnabled        // PUBLISHED_NOT_ENABLED with a known fixed version
	kindUpstream          // known fixed version, status unverified/unknown
	kindNone              // no known fixed version
)

// kindOrder is the display order for fix-evidence kinds.
var kindOrder = []int{kindApt, kindUpstream, kindPro, kindNotEnabled, kindNone}

func actions(p *writer, res score.Result, opts Options) {
	if len(res.Actions) == 0 {
		return
	}
	p.printf("\n%s%s\n", p.icon("⚒ ", ""), p.paint(colorBold, "How to fix"))
	anyAPT := false
	for _, a := range res.Actions {
		if a.Status == string(correlate.RemediationAvailableAPT) {
			anyAPT = true
		}
	}
	switch {
	case opts.Distro == "debian" || opts.Distro == "ubuntu":
		if anyAPT {
			p.printWrapped("  ", "For packages with available fixes, check for updates:")
		} else {
			p.printWrapped("  ", "Updates may help, but a fix is not confirmed for this system's repositories:")
		}
		p.printf("    sudo apt update && sudo apt upgrade\n")
	case opts.Distro == "":
		p.printWrapped("  ", "Check for available updates with your system package manager.")
	}
	p.printf("\n  %s\n", p.paint(colorBold, "Priority packages"))
	type group struct {
		name, abi string
		ids       map[string]bool // every grouped CVE ID
		cveKind   map[string]int  // resolved fix-evidence kind per CVE (weakest wins)
		kinds     map[int]bool    // kinds present, from the actions themselves
		kindVer   map[int]string  // highest known fixed version per kind
		exact     bool
		fallback  int
		findings  int
		actions   int
		statuses  map[string]bool
	}
	type groupKey struct{ name, abi string }
	groups := map[groupKey]*group{}
	var order []groupKey
	for _, a := range res.Actions {
		key := groupKey{a.Component, a.FixedKernelABI}
		g := groups[key]
		if g == nil {
			g = &group{name: a.Component, abi: a.FixedKernelABI, ids: map[string]bool{}, cveKind: map[string]int{}, kinds: map[int]bool{}, kindVer: map[int]string{}, statuses: map[string]bool{}, exact: true}
			groups[key] = g
			order = append(order, key)
		}
		k := kindOf(a)
		g.kinds[k] = true
		if k != kindNone {
			g.kindVer[k] = maxVersion(g.kindVer[k], a.FixedVersion)
		}
		if len(a.CVEIDs) != a.CVEs || a.Findings > a.CVEs {
			g.exact = false
		}
		for _, id := range a.CVEIDs {
			g.ids[id] = true
			if old, ok := g.cveKind[id]; !ok || k > old {
				g.cveKind[id] = k
			}
		}
		if a.CVEs > g.fallback {
			g.fallback = a.CVEs
		}
		g.findings += a.Findings
		g.actions++
		g.statuses[remediationText(a.Status)] = true
	}
	for i, key := range order {
		if !opts.Detailed && i == 5 {
			p.truncated = true
			p.printf("  ... and %d more (use --detailed to see all)\n", len(order)-i)
			break
		}
		g := groups[key]
		n := len(g.ids)
		if n == 0 {
			n = g.fallback
		}
		unit := "CVEs"
		if n == 0 {
			n = g.findings
			unit = "findings"
			if n == 1 {
				unit = "finding"
			}
		} else if n == 1 {
			unit = "CVE"
		}
		count := fmt.Sprintf("%d %s", n, unit)
		if !g.exact && g.actions > 1 {
			count = "CVEs (exact total unknown)"
		}

		abiText := ""
		abiSuffix := ""
		if g.abi != "" {
			abiText = "kernel ABI " + g.abi + " or later within the validated kernel series"
			abiSuffix = "; " + abiText
		}

		var present []int
		for _, k := range kindOrder {
			if g.kinds[k] {
				present = append(present, k)
			}
		}

		var line string
		switch {
		case len(present) <= 1:
			k := kindNone
			if len(present) == 1 {
				k = present[0]
			}
			if k == kindNone {
				target := "no fixed version known yet"
				if g.abi != "" {
					target = abiText
				}
				line = fmt.Sprintf("%s: %s, %s", g.name, count, target)
			} else {
				line = fmt.Sprintf("%s: %s, %s", g.name, count, singleTarget(k, g.kindVer[k])) + abiSuffix
			}
		case g.exact:
			counts := map[int]int{}
			for _, k := range g.cveKind {
				counts[k]++
			}
			var frags []string
			first := true
			for _, k := range kindOrder {
				if counts[k] == 0 {
					continue
				}
				frags = append(frags, numberedFrag(k, counts[k], g.kindVer[k], first))
				first = false
			}
			line = g.name + ": " + strings.Join(frags, ", ") + abiSuffix
		default:
			var frags []string
			for _, k := range kindOrder {
				if g.kinds[k] {
					frags = append(frags, qualFrag(k, g.kindVer[k]))
				}
			}
			line = fmt.Sprintf("%s: %s, %s", g.name, count, strings.Join(frags, "; ")) + abiSuffix
		}

		if opts.Detailed {
			var statuses []string
			for status := range g.statuses {
				statuses = append(statuses, status)
			}
			sort.Strings(statuses)
			line += " (" + strings.Join(statuses, "; ") + ")"
		}
		p.printWrapped("  ", line)
	}
}

// kindOf classifies an action's fix evidence. A fixed version only counts when
// it is a valid Debian version; the remediation status then decides whether
// that fix is reachable on this host.
func kindOf(a score.Action) int {
	if a.FixedVersion == "" || correlate.ValidateDebianVersion(a.FixedVersion) != nil {
		return kindNone
	}
	switch a.Status {
	case string(correlate.RemediationAvailableAPT):
		return kindApt
	case string(correlate.RemediationRequiresPro):
		return kindPro
	case string(correlate.RemediationPublishedNotEnabled):
		return kindNotEnabled
	default:
		return kindUpstream
	}
}

// singleTarget is the fix phrasing when a package's CVEs all share one kind.
func singleTarget(kind int, ver string) string {
	switch kind {
	case kindApt:
		return "update to " + ver + " or newer"
	case kindPro:
		return "distro lists a fix in package version " + ver + " (fix needs Ubuntu Pro)"
	case kindNotEnabled:
		return "distro lists a fix in package version " + ver + " (fix published but not enabled on this system)"
	case kindUpstream:
		return "distro lists a fix in package version " + ver + " (not confirmed for this system's repositories)"
	default:
		return "no fixed version known yet"
	}
}

// numberedFrag is one clause of a mixed-evidence package line when the CVE
// counts per kind are derivable. Only the first clause carries the "CVEs" unit.
func numberedFrag(kind, count int, ver string, first bool) string {
	unit := ""
	if first {
		unit = " CVEs"
		if count == 1 {
			unit = " CVE"
		}
	}
	switch kind {
	case kindApt:
		return fmt.Sprintf("%d%s fixed by updating to %s or newer", count, unit, ver)
	case kindPro:
		return fmt.Sprintf("%d%s with a distro-listed fix (needs Ubuntu Pro)", count, unit)
	case kindNotEnabled:
		return fmt.Sprintf("%d%s with a distro-listed fix (not enabled here)", count, unit)
	case kindUpstream:
		return fmt.Sprintf("%d%s with a distro-listed fix (not confirmed here)", count, unit)
	default:
		return fmt.Sprintf("%d%s with no fix known yet", count, unit)
	}
}

// qualFrag is one clause of a mixed-evidence package line when per-kind CVE
// counts are not derivable; it describes the kind without a number.
func qualFrag(kind int, ver string) string {
	switch kind {
	case kindApt:
		return "some fixed by updating to " + ver + " or newer"
	case kindPro:
		return "some with a distro-listed fix need Ubuntu Pro"
	case kindNotEnabled:
		return "some with a distro-listed fix not enabled here"
	case kindUpstream:
		return "some with a distro-listed fix not confirmed here"
	default:
		return "some with no fix known yet"
	}
}

// maxVersion returns the higher of two Debian versions; an unparseable or empty
// value yields the other.
func maxVersion(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	x, e := version.NewVersion(a)
	y, f := version.NewVersion(b)
	if e == nil && f == nil && y.Compare(x) > 0 {
		return b
	}
	return a
}

func idWidth(list []score.Contribution, limit int) int {
	w := 16
	for i, c := range list {
		if i >= limit {
			break
		}
		if n := utf8.RuneCountInString(c.CVE); n > w {
			w = n
		}
	}
	// CVE IDs are ASCII, so rune counts suffice for column widths.
	if w > 32 {
		w = 32
	}
	return w
}
func idWidthInfo(list []score.InformationalFinding) int {
	w := 16
	for i, c := range list {
		if i >= 15 {
			break
		}
		if n := utf8.RuneCountInString(c.CVE); n > w {
			w = n
		}
	}
	// CVE IDs are ASCII, so rune counts suffice for column widths.
	if w > 32 {
		w = 32
	}
	return w
}

// countText says how many CVEs an action covers; a finding without a CVE
// (an unresolved kernel) is counted as a finding.
func countText(a score.Action) string {
	n, unit := a.CVEs, "CVE"
	if n == 0 {
		n, unit = a.Findings, "finding"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

// remediationText describes a remediation status without implying an action
// the data does not verify.
func remediationText(status string) string {
	switch status {
	case string(correlate.RemediationAvailableAPT):
		return "fix available through apt"
	case string(correlate.RemediationRequiresPro):
		return "fix requires Ubuntu Pro"
	case string(correlate.RemediationPublishedNotEnabled):
		return "fix published, not enabled on this host"
	case string(correlate.RemediationNoVerifiedPath):
		return "no verified fix path"
	default:
		return "fix path not verified"
	}
}

// findingsList prints the findings, optionally filtered by disclosure date.
func findingsList(p *writer, res score.Result, findings []correlate.Finding, opts Options) {
	type key struct{ cve, comp string }
	dates := map[key]time.Time{}
	ends := map[key]time.Time{}
	for _, f := range findings {
		if f.DisclosureDate != nil {
			t, end, ok := parseDate(*f.DisclosureDate)
			k := key{f.CVE, score.ComponentOf(f)}
			if old, exists := dates[k]; ok && (!exists || t.Before(old) || (t.Equal(old) && end.Before(ends[k]))) {
				dates[k], ends[k] = t, end
			}
		}
	}
	all := res.Explain.Contributions
	if len(all) == 0 {
		return
	}
	list := make([]score.Contribution, 0, len(all))
	undated := 0
	for _, c := range all {
		if opts.Recent > 0 {
			k := key{c.CVE, c.Component}
			t, ok := dates[k]
			if !ok {
				undated++
				continue
			}
			if ends[k].Before(opts.Now.Add(-opts.Recent)) || t.After(opts.Now) {
				continue
			}
		}
		list = append(list, c)
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Points != list[j].Points {
			return list[i].Points > list[j].Points
		}
		if list[i].Component != list[j].Component {
			return list[i].Component < list[j].Component
		}
		return list[i].CVE < list[j].CVE
	})

	p.printf("\n")
	if opts.Recent > 0 {
		p.printf("%s\n", p.paint(colorBold, fmt.Sprintf("Findings disclosed in the last %s", opts.RecentLabel)))
		shown := len(list)
		limit := opts.MaxFindings
		if limit <= 0 {
			limit = len(list)
			if !opts.Detailed {
				limit = 5
			}
		}
		if shown > limit {
			shown = limit
		}
		notice := fmt.Sprintf("view filter: showing %d of %d findings", shown, len(all))
		if !res.Unavailable {
			notice += "; the score above is unchanged"
		}
		for _, l := range wrap(notice, p.width-2) {
			p.printf("  %s\n", p.paint(colorDim, l))
		}
		if undated > 0 {
			for _, l := range wrap(fmt.Sprintf("%d findings have no usable disclosure date and are not shown", undated), p.width-2) {
				p.printf("  %s\n", p.paint(colorDim, l))
			}
		}
	} else {
		p.printf("%s%s\n", p.icon("☷ ", ""), p.paint(colorBold, "Findings"))
	}
	limit := opts.MaxFindings
	if limit <= 0 {
		limit = len(list)
		if !opts.Detailed {
			limit = 5
		}
	}
	for i, c := range list {
		if i == limit {
			p.truncated = true
			p.printf("  ... and %d more (use --detailed to see all)\n", len(list)-limit)
			break
		}
		cve := c.CVE
		if cve == "" {
			cve = "(no CVE)"
		}
		pri := c.Priority
		if pri == "" {
			pri = "no priority"
			if c.CVSSSource == "nvd" && c.CVSS != nil {
				pri = fmt.Sprintf("NVD CVSS %.1f", *c.CVSS)
			}
		}
		line := fmt.Sprintf("%-*s %-18s %-24s %s", idWidth(list, limit), cve, c.Component, strings.ToLower(strings.ReplaceAll(c.Exposure, "_", " ")), pri)
		if p.color {
			for _, l := range wrap(line, p.width-4) {
				p.printf("  %s\n", p.paint(levelColor(strings.ToUpper(c.Priority)), "◆ "+l))
			}
		} else {
			p.printWrapped("  ", line)
		}
	}
	if len(list) == 0 {
		p.printf("  none\n")
	}
}

// parseDate accepts the date layouts the feeds use.
func parseDate(s string) (time.Time, time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02", "20060102"} {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC()
			end := t
			if layout == "2006-01-02" || layout == "20060102" {
				end = t.Add(24*time.Hour - time.Nanosecond)
			}
			return t, end, true
		}
	}
	return time.Time{}, time.Time{}, false
}

// wrap breaks s into lines of at most width runes, splitting long words.
func wrap(s string, width int) []string {
	if utf8.RuneCountInString(s) <= width {
		return []string{s}
	}
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		for utf8.RuneCountInString(word) > width {
			if line != "" {
				lines = append(lines, line)
				line = ""
			}
			r := []rune(word)
			lines = append(lines, string(r[:width]))
			word = string(r[width:])
		}
		if line == "" {
			line = word
		} else if utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) <= width {
			line += " " + word
		} else {
			lines = append(lines, line)
			line = word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}
