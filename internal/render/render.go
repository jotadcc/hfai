// Package render prints the terminal summary of a scan: score, level,
// verdict, counts, the explanation of the score, remediation actions and the
// findings, with NO_COLOR and width handling and an optional --recent view
// filter.
package render

import (
	"fmt"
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
	// Color enables ANSI colors. Callers set it from NO_COLOR and the terminal.
	Color bool
	// Width is the terminal width; values below 40 fall back to 80.
	Width int
	// Recent, when positive, restricts the findings list to CVEs disclosed
	// within that window before Now. It is a view filter: it never changes
	// the score, level or explanation.
	Recent time.Duration
	// RecentLabel is how the window was written ("7d"), for the header.
	RecentLabel string
	// Now is the reference time for Recent.
	Now time.Time
	// MaxFindings bounds the findings list; 0 means 15.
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

func levelColor(level string) string {
	switch level {
	case score.LevelCritical:
		return colorCritical
	case score.LevelHigh:
		return colorHigh
	case score.LevelModerate:
		return colorModerate
	default:
		return colorLow
	}
}

// Summary writes the terminal summary. findings are the correlation findings
// the result was scored from; they supply disclosure dates for --recent.
func Summary(w io.Writer, res score.Result, findings []correlate.Finding, opts Options) error {
	width := opts.Width
	if width < 40 {
		width = defaultWidth
	}
	p := &writer{w: w, color: opts.Color, width: width}

	p.printf("%s\n\n", p.paint(colorBold, "HFAI — CVE security check"))

	if res.Unavailable {
		p.printf("Risk score: %s\n", p.paint(colorBold, "not available"))
	} else {
		dot := p.paint(levelColor(res.Level), "●")
		p.printf("Risk score: %s / 100  %s %s\n", p.paint(colorBold, fmt.Sprint(res.Score)), dot, p.paint(levelColor(res.Level), res.Level))
	}
	p.printf("Confidence: %s\n", res.Confidence)
	if !res.Unavailable {
		p.printf("Critical %d   High %d   Medium %d\n", res.Counts.Critical, res.Counts.High, res.Counts.Medium)
	}
	p.printf("\n")
	for _, line := range wrap(res.Verdict, width-2) {
		p.printf("  %s\n", line)
	}

	if len(res.Gaps) > 0 {
		p.printf("\n%s\n", p.paint(colorBold, "Could not assess"))
		for _, g := range res.Gaps {
			for i, line := range wrap(g, width-4) {
				p.printf("  %s%s\n", bullet(i), line)
			}
		}
	}
	if len(res.Notes) > 0 {
		p.printf("\n%s\n", p.paint(colorBold, "Data quality"))
		for _, n := range res.Notes {
			for i, line := range wrap(n, width-4) {
				p.printf("  %s%s\n", bullet(i), line)
			}
		}
	}

	if !res.Unavailable {
		explain(p, res)
	}
	actions(p, res)
	findingsList(p, res, findings, opts)
	return p.err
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
		p.printf("  %s\n", truncate(line, p.width-2))
		var mods []string
		mods = append(mods, fmt.Sprintf("base %d (%s)", c.Base, c.BaseSource))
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
		p.printf("      %s\n", truncate(strings.Join(mods, ", "), p.width-6))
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
	for _, l := range wrap(line, p.width-2) {
		p.printf("  %s\n", l)
	}
}

// actions prints remediation, reported separately from exposure.
func actions(p *writer, res score.Result) {
	if len(res.Actions) == 0 {
		return
	}
	p.printf("\n%s\n", p.paint(colorBold, "Remediation (separate from exposure)"))
	const maxActions = 8
	for i, a := range res.Actions {
		if i == maxActions {
			p.printf("  ... and %d more\n", len(res.Actions)-maxActions)
			break
		}
		target := ""
		switch {
		case a.FixedKernelABI != "":
			target = ", kernel ABI " + a.FixedKernelABI + " or later"
		case a.FixedVersion != "":
			target = ", fixed in " + a.FixedVersion
		}
		line := fmt.Sprintf("%s: %s%s - %s", a.Component, remediationText(a.Status), target, countText(a))
		p.printf("  %s\n", truncate(line, p.width-2))
	}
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
	dates := map[key]string{}
	for _, f := range findings {
		if f.DisclosureDate != nil {
			dates[key{f.CVE, score.ComponentOf(f)}] = *f.DisclosureDate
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
			t, ok := parseDate(dates[key{c.CVE, c.Component}])
			if !ok {
				undated++
				continue
			}
			if t.Before(opts.Now.Add(-opts.Recent)) || t.After(opts.Now) {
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
		p.printf("  %s\n", p.paint(colorDim, fmt.Sprintf("view filter: showing %d of %d findings; the score above is unchanged", len(list), len(all))))
		if undated > 0 {
			p.printf("  %s\n", p.paint(colorDim, fmt.Sprintf("%d findings have no usable disclosure date and are not shown", undated)))
		}
	} else {
		p.printf("%s\n", p.paint(colorBold, "Findings"))
	}
	limit := opts.MaxFindings
	if limit <= 0 {
		limit = 15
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
		}
		line := fmt.Sprintf("%-16s %-18s %-24s %s", cve, c.Component, strings.ToLower(strings.ReplaceAll(c.Exposure, "_", " ")), pri)
		p.printf("  %s\n", truncate(line, p.width-2))
	}
	if len(list) == 0 {
		p.printf("  none\n")
	}
}

// parseDate accepts the date layouts the feeds use.
func parseDate(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02", "20060102"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// wrap breaks s into lines of at most width runes at spaces.
func wrap(s string, width int) []string {
	if width < 20 {
		width = 20
	}
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		switch {
		case line == "":
			line = word
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) <= width:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// truncate shortens s to width runes with an ellipsis.
func truncate(s string, width int) string {
	if width < 4 || utf8.RuneCountInString(s) <= width {
		return s
	}
	r := []rune(s)
	return string(r[:width-1]) + "…"
}
