package share

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jotadcc/hfai/internal/distro"
	"golang.org/x/image/font"
)

const (
	Width  = 1080
	Height = 1350
)

// Card-only verdicts. They are deliberately shorter than the terminal
// verdicts in internal/score (which refer to the findings printed below the
// score): the card has no findings list, so each line stands on its own and
// fits one or two lines of the banner at 36px. None name a direction such as
// "below", and all are clean.
const (
	verdictLow         = "Low band, but not a clean bill of health. Review anything still unresolved."
	verdictModerate    = "Nothing's on fire, but it's worth a look before these findings compound."
	verdictHigh        = "There's a real gap between you and 'fine.' Worth a read today."
	verdictCritical    = "This one doesn't wait for a quiet weekend. Start now."
	verdictUnavailable = "Couldn't get a clear picture this time — not good news, just no news. Check your network and cache."
)

// markerEndOfLife is the generic end-of-life marker drawn on the card. It names
// no release, version, codename or date, so the privacy check still passes
// (docs/md-design §6); the terminal summary and JSON carry the dated notice.
const markerEndOfLife = "unsupported release"

type SeverityCounts struct{ Critical, High, Medium int }
type Card struct {
	Score       int
	Level       string
	Verdict     string
	Confidence  string
	Unavailable bool
	Example     bool
	// EndOfLife shows a generic "unsupported release" marker on the card for a
	// scan of a release past its security-support window. It never carries the
	// release name, version, codename or date (docs/md-design §6).
	EndOfLife   bool
	Counts      SeverityCounts
	HFAIVersion string
	CreatedAt   time.Time
}

var versionPattern = regexp.MustCompile(`^(dev|v?[0-9]+\.[0-9]+\.[0-9]+(-(rc|beta|alpha)\.?[0-9]+|-[0-9]+-g[0-9a-f]{7,40})?)$`)
var privacyPattern = regexp.MustCompile(buildPrivacyPattern())

// buildPrivacyPattern assembles the share-card privacy denylist: every
// registry distro ID and codename (internal/distro), so adding a future
// registry row — Ubuntu or Debian — blocks that release's name here with no
// second edit. "jammy"/"focal" are also listed: they are older Ubuntu
// codenames the registry deliberately does not carry (pre-24.04), so a leak
// of either is still rejected. The rest (LTS marker, IPv4/IPv6/MAC shapes,
// path separators, CVE IDs) is unrelated to the registry and unchanged.
//
// Only *dotted* release versions (e.g. "24.04") are added to the version
// alternation. A bare numeric major such as Debian's "11"/"12"/"13" is
// indistinguishable from the numeric score and finding counts the card is
// meant to show (both render as "12"), so blocking it would reject a valid
// card whose score happens to be 11-13. The card never renders a release
// version in the first place (the allow-list in Texts carries only score,
// level, counts, confidence, verdict, version and timestamp), so leaving a
// bare major out of the denylist leaks nothing.
func buildPrivacyPattern() string {
	nameSeen := map[string]bool{}
	var names []string
	addName := func(n string) {
		if n != "" && !nameSeen[n] {
			nameSeen[n] = true
			names = append(names, regexp.QuoteMeta(n))
		}
	}
	for _, n := range []string{"jammy", "focal"} {
		addName(n)
	}
	versionSeen := map[string]bool{}
	var versions []string
	addVersion := func(v string) {
		if v != "" && strings.Contains(v, ".") && !versionSeen[v] {
			versionSeen[v] = true
			versions = append(versions, regexp.QuoteMeta(v))
		}
	}
	for _, r := range distro.All() {
		addName(r.ID)
		addName(r.Codename)
		addVersion(r.VersionID)
	}
	sort.Strings(names)
	sort.Strings(versions)

	return `(?i)` + strings.Join(names, "|") +
		`|\b(` + strings.Join(versions, "|") + `)\b` +
		`|\blts\b|\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b|::|[0-9a-f]{1,4}(:[0-9a-f]{1,4}){3,}|[0-9a-f]{2}([:-][0-9a-f]{2}){5}|[/\\@]|CVE-[0-9]{4}-[0-9]+`
}

// VerdictFor returns the canonical verdict for a level or an unavailable assessment.
func VerdictFor(level string, unavailable bool) (string, error) {
	var verdict string
	switch level {
	case "LOW":
		verdict = verdictLow
	case "MODERATE":
		verdict = verdictModerate
	case "HIGH":
		verdict = verdictHigh
	case "CRITICAL":
		verdict = verdictCritical
	case "":
		if !unavailable {
			return "", fmt.Errorf("share: missing level")
		}
	default:
		return "", fmt.Errorf("share: invalid level")
	}
	if unavailable {
		return verdictUnavailable, nil
	}
	return verdict, nil
}

func (c Card) Validate() error {
	if !c.Unavailable && (c.Score < 0 || c.Score > 100) {
		return fmt.Errorf("share: invalid score: %d", c.Score)
	}
	verdict, err := VerdictFor(c.Level, c.Unavailable)
	if err != nil {
		return err
	}
	if !c.Unavailable {
		bounds := map[string][2]int{"LOW": {0, 24}, "MODERATE": {25, 49}, "HIGH": {50, 79}, "CRITICAL": {80, 100}}
		band := bounds[c.Level]
		if c.Score < band[0] || c.Score > band[1] {
			return fmt.Errorf("share: score does not match level")
		}
	}
	if c.Verdict != verdict {
		return fmt.Errorf("share: verdict does not match assessment")
	}
	switch c.Confidence {
	case "HIGH", "MEDIUM", "LOW":
	default:
		return fmt.Errorf("share: invalid confidence")
	}
	if c.Counts.Critical < 0 || c.Counts.High < 0 || c.Counts.Medium < 0 {
		return fmt.Errorf("share: negative count")
	}
	if !versionPattern.MatchString(c.HFAIVersion) {
		return fmt.Errorf("share: invalid version")
	}
	for _, value := range []string{c.Level, c.Verdict, c.Confidence, c.HFAIVersion} {
		if privacyPattern.MatchString(value) {
			return fmt.Errorf("share: sensitive data in card field")
		}
	}
	for _, value := range c.Texts() {
		// These exact strings are fixed renderer-owned labels, not card input.
		if value == "/ 100" || value == "N/A" || value == "github.com/jotadcc/hfai" {
			continue
		}
		if privacyPattern.MatchString(value) {
			return fmt.Errorf("share: sensitive data in rendered text")
		}
	}
	return nil
}

// wrapVerdict uses the same font and width as the renderer.
func wrapVerdict(s string, face font.Face) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		next := word
		if line != "" {
			next = line + " " + word
		}
		if line != "" && font.MeasureString(face, next).Ceil() > verdictTextWidth {
			lines = append(lines, line)
			line = word
		} else {
			line = next
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// Texts returns the exact strings drawn, in drawing order.
func (c Card) Texts() []string {
	faces, err := newFaces()
	if err != nil {
		return nil
	}
	defer faces.close()
	return c.texts(faces.regular)
}
func (c Card) texts(face font.Face) []string {
	score, level := strconv.Itoa(c.Score), c.Level+" RISK"
	if c.Unavailable {
		score, level = "N/A", "NOT ASSESSED"
	}
	meta := c.CreatedAt.UTC().Format("2006-01-02") + " UTC · hfai " + c.HFAIVersion
	counts := []string{strconv.Itoa(c.Counts.Critical), strconv.Itoa(c.Counts.High), strconv.Itoa(c.Counts.Medium)}
	if c.Unavailable {
		counts = []string{"–", "–", "–"}
	}
	t := []string{">", "_", "hfai", "how fragile am i?", score}
	if !c.Unavailable {
		t = append(t, "/ 100")
	}
	t = append(t, level, "hfai scan", "$ hfai scan", "score", score)
	if !c.Unavailable {
		t = append(t, "/ 100")
	}
	t = append(t, "level")
	if c.Unavailable {
		t = append(t, "NOT ASSESSED")
	} else {
		t = append(t, c.Level, "confidence", c.Confidence)
	}
	t = append(t, "critical", counts[0], "high", counts[1], "medium", counts[2])
	t = append(t, wrapVerdict(c.Verdict, face)...)
	if c.Example {
		t = append(t, "Example data")
	}
	if c.EndOfLife {
		t = append(t, markerEndOfLife)
	}
	return append(t, meta, "github.com/jotadcc/hfai")
}
