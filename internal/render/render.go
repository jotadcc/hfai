// Package render prints the terminal summary of a scan: score, level,
// verdict, counts, the explanation of the score, remediation actions and the
// findings, with NO_COLOR and width handling and an optional --recent view
// filter.
package render

import (
	"fmt"
	version "github.com/knqyf263/go-deb-version"
	"io"
	"sort"
	"strings"
	"time"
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
	w     io.Writer
	color bool
	width int
	err   error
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
			for i, line := range wrap(n, width-4) {
				p.printf("  %s%s\n", bullet(i), line)
			}
		}
	}

	if len(res.Gaps) > 0 {
		p.printf("\n%s\n", p.paint(colorBold, "Could not assess"))
		for _, g := range res.Gaps {
			for i, line := range wrap(g, width-4) {
				p.printf("  %s%s\n", bullet(i), line)
			}
		}
	}
	if len(res.Notes) > 0 && !opts.Detailed {
		msg := "Some data is incomplete or out of date (see --detailed)"
		if res.IncompleteFindings > 0 {
			msg = fmt.Sprintf("%d findings have incomplete data (see --detailed)", res.IncompleteFindings)
		}
		p.printf("\n")
		p.printWrapped("", p.icon("⚠", "Warning:")+" "+msg)
	}
	if len(res.Notes) > 0 && opts.Detailed {
		p.printf("\n%s\n", p.paint(colorBold, "Data quality"))
		for _, n := range res.Notes {
			for i, line := range wrap(n, width-4) {
				p.printf("  %s%s\n", bullet(i), line)
			}
		}
	}

	otherKernels(p, nonRunningKernels)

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
	return p.err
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
		p.printf("\n%s\n", p.paint(colorDim, fmt.Sprintf("%d low-priority Debian notes are not scored; see --detailed", len(res.Informational))))
		return
	}
	p.printf("\n%s\n", p.paint(colorBold, fmt.Sprintf("Informational (%d, not scored)", len(res.Informational))))
	for _, l := range wrap("marked unimportant by Debian; shown with their real exposure, not counted toward the score", p.width-2) {
		p.printf("  %s\n", p.paint(colorDim, l))
	}
	const maxShown = 15
	for i, inf := range res.Informational {
		if i == maxShown {
			p.printf("  ... and %d more\n", len(res.Informational)-maxShown)
			break
		}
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
func otherKernels(p *writer, imgs []correlate.NonRunningKernelImage) {
	if len(imgs) == 0 {
		return
	}
	p.printf("\n%s\n", p.paint(colorBold, "Other installed kernel images (not scored)"))
	const maxShown = 3
	for i, img := range imgs {
		if i == maxShown {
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
		p.printf("  and %d more packages add to the score\n", res.Explain.Tail.Count)
	}
}

func actions(p *writer, res score.Result, opts Options) {
	if len(res.Actions) == 0 {
		return
	}
	p.printf("\n%s%s\n", p.icon("⚒ ", ""), p.paint(colorBold, "How to fix"))
	apt := false
	for _, a := range res.Actions {
		if a.Status == string(correlate.RemediationAvailableAPT) {
			apt = true
		}
	}
	if apt && (opts.Distro == "debian" || opts.Distro == "ubuntu") {
		p.printWrapped("  ", "For packages with available fixes, check for updates:")
		p.printf("    sudo apt update && sudo apt upgrade\n")
	} else if opts.Distro == "" {
		p.printWrapped("  ", "Check for available updates with your system package manager.")
	}
	p.printf("\n  %s\n", p.paint(colorBold, "Priority packages"))
	type group struct {
		name, fixed     string
		ids             map[string]bool
		fixIDs          map[string]bool
		unknownIDs      map[string]bool
		exact, allFixed bool
		fallback        int
		findings        int
		actions         int
		statuses        map[string]bool
		abi             string
	}
	type groupKey struct{ name, abi string }
	groups := map[groupKey]*group{}
	var order []groupKey
	for _, a := range res.Actions {
		key := groupKey{a.Component, a.FixedKernelABI}
		g := groups[key]
		if g == nil {
			g = &group{name: a.Component, abi: a.FixedKernelABI, ids: map[string]bool{}, fixIDs: map[string]bool{}, unknownIDs: map[string]bool{}, statuses: map[string]bool{}, exact: true, allFixed: true}
			groups[key] = g
			order = append(order, key)
		}
		known := a.FixedVersion != "" && correlate.ValidateDebianVersion(a.FixedVersion) == nil
		if !known {
			g.allFixed = false
		}
		if len(a.CVEIDs) != a.CVEs || a.Findings > a.CVEs {
			g.exact = false
		}
		for _, id := range a.CVEIDs {
			g.ids[id] = true
			if known {
				g.fixIDs[id] = true
			} else {
				g.unknownIDs[id] = true
			}
		}
		if a.CVEs > g.fallback {
			g.fallback = a.CVEs
		}
		g.findings += a.Findings
		g.actions++
		g.statuses[remediationText(a.Status)] = true
		if known {
			if g.fixed == "" {
				g.fixed = a.FixedVersion
			} else {
				x, e := version.NewVersion(a.FixedVersion)
				y, f := version.NewVersion(g.fixed)
				if e == nil && f == nil && x.Compare(y) > 0 {
					g.fixed = a.FixedVersion
				}
			}
		}
	}
	for i, key := range order {
		if !opts.Detailed && i == 8 {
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
		target := "no fixed version known yet"
		if g.fixed != "" && g.allFixed {
			target = "update to " + g.fixed + " or newer"
			if g.abi != "" {
				target += "; kernel ABI " + g.abi + " or later within the validated kernel series"
			}
		} else if g.abi != "" {
			target = "kernel ABI " + g.abi + " or later within the validated kernel series"
		}
		count := fmt.Sprintf("%d %s", n, unit)
		if !g.exact && g.actions > 1 {
			count = "CVEs (exact total unknown)"
		}
		line := fmt.Sprintf("%s: %s, %s", g.name, count, target)
		if g.fixed != "" && !g.allFixed {
			if g.exact && len(g.unknownIDs) > 0 {
				for id := range g.unknownIDs {
					delete(g.fixIDs, id)
				}
				line = fmt.Sprintf("%s: %s (%d fixable by updating to %s or newer; the rest have no known fixed version yet)", g.name, count, len(g.fixIDs), g.fixed)
			} else {
				line = fmt.Sprintf("%s: %s (some have a known fixed version at or below %s; some have no known fixed version yet)", g.name, count, g.fixed)
			}
			if g.abi != "" {
				line += "; kernel ABI " + g.abi + " or later within the validated kernel series"
			}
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
			limit = 9
			if opts.Detailed {
				limit = 15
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
		limit = 9
		if opts.Detailed {
			limit = 15
		}
	}
	for i, c := range list {
		if i == limit {
			p.printf("  ... and %d more\n", len(list)-limit)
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
