// Package score turns correlation findings into the HFAI score described in
// docs/scoring.md: a deterministic 0-100 number with a level, a verdict, a
// confidence indicator and an explanation of every point.
//
// All arithmetic is exact integer arithmetic (percent factors and integer
// rank weights), so the same findings always give the same score and
// rounding never depends on floating point.
package score

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/jotadcc/hfai/internal/correlate"
)

// Levels.
const (
	LevelLow      = "LOW"
	LevelModerate = "MODERATE"
	LevelHigh     = "HIGH"
	LevelCritical = "CRITICAL"
)

// Confidence values.
const (
	ConfidenceHigh   = "HIGH"
	ConfidenceMedium = "MEDIUM"
	ConfidenceLow    = "LOW"
)

// Verdict lines (docs/scoring.md §Verdict lines). These are owned by the
// scorer and refer to the findings printed below the score. The share card has
// no findings list, so it carries its own, shorter verdicts in internal/share.
const (
	VerdictLow         = "Low band for this scan — not a clean bill of health. Skim the findings below, especially anything still unresolved."
	VerdictModerate    = "Nothing's on fire, but the findings below are worth a look before they compound."
	VerdictHigh        = "There's a real gap between you and 'fine.' Worth reading the findings below today."
	VerdictCritical    = "This one doesn't wait for a quiet weekend — start with the findings below."
	VerdictUnavailable = "HFAI couldn't get a clear picture this time — that's not good news, it's no news. Check your network and cache and try again."
)

// NoScore is the Score of an unavailable assessment. It is deliberately not 0,
// which would read as clean.
const NoScore = -1

// Constants from docs/scoring.md. Per-finding points are kept in units of
// 1e-8 points: base points times four percent factors (KEV, remediation,
// reboot, no-fix). Weighted sums multiply that scale by 100 (rank weights in
// percent).
const (
	microScale    = 100_000_000
	weightedScale = microScale * 100
	findingCapPts = 60 // step 3
	uncertainBase = 10 // step 1: no usable severity, and floor for UNKNOWN exposure
	tailPercent   = 15 // step 4: 0.15 of the contributions beyond rank 5
	tailCapPts    = 15 // step 4: tail cap
	kevFloor      = 85 // step 6
	noFixPercent  = 25 // step 2: no fix exists yet
	moderateFloor = 25 // step 7: lowest MODERATE score, and the end-of-life floor
)

// rankWeights are the step 4 weights for ranks 1-5, in percent.
var rankWeights = [5]int64{100, 70, 50, 35, 25}

// Result is the output of Score.
type Result struct {
	IncompleteFindings int `json:"-"`
	// Score is 0-100, or NoScore when Unavailable.
	Score int `json:"score"`
	// Level is empty when Unavailable.
	Level      string `json:"level,omitempty"`
	Verdict    string `json:"verdict"`
	Confidence string `json:"confidence"`
	// Unavailable means a primary feed left exposure unassessed, or nothing
	// could be assessed: there is no score, and it is never a clean reading.
	Unavailable bool `json:"unavailable"`
	// Gaps lists coverage gaps ("source: reason"); non-empty means Unavailable.
	Gaps []string `json:"gaps,omitempty"`
	// Notes carry freshness and confidence flags; staleness is never silent.
	Notes []string `json:"notes,omitempty"`
	// Notices carry release-level advisories that are not coverage gaps —
	// currently only the end-of-life notice — copied unchanged from the
	// correlation result. Printed in the terminal summary and JSON output.
	Notices []string `json:"notices,omitempty"`
	// EndOfLife marks a scan of a release past its security-support window. It
	// drives the MODERATE score floor (Explain.EOLFloor) and the generic
	// "unsupported release" marker on the share card. Supported releases leave
	// it false.
	EndOfLife bool `json:"end_of_life,omitempty"`
	// Resolved and Checked count every correlation finding checked; Resolved
	// excludes UNKNOWN. Checked is 0 when there was nothing to check.
	Resolved int `json:"resolved"`
	Checked  int `json:"checked"`
	// Counts are unique non-clean CVEs by severity tier, for the share card.
	Counts Counts `json:"counts"`
	// Informational lists Debian "unimportant" findings scored at zero weight
	// (§5.3). They keep their real exposure state and are reported separately so
	// they stay visible — never folded into the score, never read as clean. The
	// count is len(Informational).
	Informational []InformationalFinding `json:"informational,omitempty"`
	// Explain shows how every point of the score was obtained.
	Explain Explain `json:"explain"`
	// Components summarize the findings per package (the kernel is one).
	Components []Component `json:"components,omitempty"`
	// Actions group remediation per component and fix target.
	Actions []Action `json:"actions,omitempty"`
}

// InformationalFinding is one zero-weight Debian "unimportant" finding (§5.3),
// reported so it stays visible with its real exposure state even though it adds
// nothing to the score.
type InformationalFinding struct {
	CVE       string `json:"cve,omitempty"`
	Component string `json:"component"`
	// Exposure is the real exposure state (never NOT_EXPOSED here), so the
	// finding never reads as fixed.
	Exposure string `json:"exposure"`
	Priority string `json:"priority,omitempty"`
}

// Counts of unique non-clean CVEs by severity tier.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
}

// Explain is the "why this score" breakdown (docs/scoring.md steps 4-6).
// Raw = round(TopPoints + Tail.Points), clamped to 100; Final applies the
// KEV floor.
type Explain struct {
	// Contributions lists every non-clean (CVE, component) pair: first the
	// ranked ones (one per package, highest first, with rank and weight),
	// then the rest, highest first, each naming the contribution that
	// represents its package.
	Contributions []Contribution `json:"contributions,omitempty"`
	// TopPoints is the weighted sum of ranks 1-5.
	TopPoints float64 `json:"top_points"`
	Tail      Tail    `json:"tail"`
	Raw       int     `json:"raw"`
	// KEVFloor is set when a known-exploited, confirmed-exposed CVE lifted
	// the score to the floor.
	KEVFloor *KEVFloor `json:"kev_floor,omitempty"`
	// EOLFloor is set when an end-of-life release lifted the score to the
	// MODERATE floor. It is applied after the KEV floor, so a score already at
	// or above the floor (including one the KEV floor raised) is unchanged.
	EOLFloor *EOLFloor `json:"eol_floor,omitempty"`
	// Final is the score, or NoScore when Partial.
	Final int `json:"final"`
	// Partial marks an unavailable assessment: the contributions are what
	// could be read, but they add up to no score.
	Partial bool `json:"partial,omitempty"`
}

// Tail explains the capped tail term over ranked packages 6 and beyond.
type Tail struct {
	Count int `json:"count"`
	// Sum is the sum of their points; Points is 0.15 of it, at most 15.
	Sum    float64 `json:"sum"`
	Points float64 `json:"points"`
	Capped bool    `json:"capped,omitempty"`
}

// KEVFloor names the finding that triggered the floor.
type KEVFloor struct {
	CVE       string `json:"cve"`
	Component string `json:"component"`
	// Exposure is the confirmed-exposed reading that triggered it.
	Exposure string `json:"exposure"`
	Floor    int    `json:"floor"`
}

// EOLFloor records that an end-of-life release raised the score to the
// MODERATE floor (docs/scoring.md §End-of-life releases).
type EOLFloor struct {
	Floor int `json:"floor"`
}

// Contribution explains one (CVE, component) pair (steps 1-4).
type Contribution struct {
	Rank      int    `json:"rank"`
	CVE       string `json:"cve,omitempty"`
	Component string `json:"component"`
	Exposure  string `json:"exposure"`
	Priority  string `json:"priority,omitempty"`
	// BaseSource is "priority", "cvss" or "uncertainty floor". When the floor
	// raised a known severity (UNKNOWN exposure), SeverityBase keeps the
	// priority/CVSS base it replaced.
	BaseSource   string `json:"base_source"`
	Base         int    `json:"base"`
	SeverityBase int    `json:"severity_base,omitempty"`
	// CVSS is the NVD base score a CVSS band came from: the base itself when
	// BaseSource is "cvss", or SeverityBase when the floor replaced it.
	CVSS           *float64 `json:"cvss,omitempty"`
	CVSSSource     string   `json:"cvss_source,omitempty"`
	CVSSVersion    string   `json:"cvss_version,omitempty"`
	CVSSMetricType string   `json:"cvss_metric_type,omitempty"`
	// Readings is how many correlation findings were grouped into this
	// contribution; Uncertain is set when any of them was UNKNOWN.
	Readings  int  `json:"readings"`
	Uncertain bool `json:"uncertain,omitempty"`
	// Multipliers in percent, in the order they apply.
	KEVPercent         int    `json:"kev_percent"`
	RemediationPercent int    `json:"remediation_percent"`
	RebootPercent      int    `json:"reboot_percent"`
	NoFixPercent       int    `json:"no_fix_percent"`
	Remediation        string `json:"remediation"`
	// Points after modifiers and the per-finding cap.
	Points float64 `json:"points"`
	Capped bool    `json:"capped,omitempty"`
	// Ranked is set on the one contribution per package that is ranked (the
	// package's highest); only then are Rank, WeightPercent and Weighted set.
	// The others name the contribution that represents their package: its
	// rank in RankedAsRank (always set) and its CVE in RankedAs (empty when
	// that contribution has no CVE, e.g. an unresolved kernel).
	Ranked       bool   `json:"ranked"`
	RankedAs     string `json:"ranked_as,omitempty"`
	RankedAsRank int    `json:"ranked_as_rank,omitempty"`
	// WeightPercent is the rank weight (100, 70, 50, 35, 25), or 15 for the
	// tail; Weighted is Points times it, before the tail cap.
	WeightPercent int     `json:"weight_percent,omitempty"`
	Weighted      float64 `json:"weighted,omitempty"`
}

// Component summarizes one package's non-clean findings.
type Component struct {
	Name     string `json:"name"`
	Findings int    `json:"findings"`
	// Highest is the component's largest single contribution.
	Highest float64 `json:"highest"`
}

// Action is a remediation reported separately from exposure: one entry per
// component, remediation status and fix target, with the number of CVEs it
// concerns. It is built from Finding.Remediation and the fix evidence only,
// never inferred from an exposure state.
type Action struct {
	CVEIDs    []string `json:"-"`
	Component string   `json:"component"`
	Status    string   `json:"status"`
	// FixedVersion and FixedKernelABI are the fix evidence; a fix must reach
	// both when both are set. Empty when none is known.
	FixedVersion   string `json:"fixed_version,omitempty"`
	FixedKernelABI string `json:"fixed_kernel_abi,omitempty"`
	// Details are the distinct remediation details of the grouped findings,
	// sorted, so no detail is presented as applying to the whole group.
	Details []string `json:"details,omitempty"`
	// CVEs counts distinct CVE IDs; Findings counts every grouped finding,
	// including one without a CVE (an unresolved kernel).
	CVEs     int `json:"cves"`
	Findings int `json:"findings"`
}

// LevelFor maps a 0-100 score to its level (step 7).
func LevelFor(score int) string {
	switch {
	case score >= 80:
		return LevelCritical
	case score >= 50:
		return LevelHigh
	case score >= moderateFloor:
		return LevelModerate
	default:
		return LevelLow
	}
}

// VerdictFor returns the verdict for a level, or for an unavailable result.
func VerdictFor(level string, unavailable bool) string {
	if unavailable {
		return VerdictUnavailable
	}
	switch level {
	case LevelCritical:
		return VerdictCritical
	case LevelHigh:
		return VerdictHigh
	case LevelModerate:
		return VerdictModerate
	default:
		return VerdictLow
	}
}

// scored is one finding with its computed contribution.
type scored struct {
	f     correlate.Finding
	comp  string
	micro int64
	c     Contribution
	tier  int // 3 critical, 2 high, 1 medium, 0 other
	// informationalZero marks a Debian "unimportant" finding that scores at
	// zero weight (§5.3): it takes no rank slot, adds no tail points and is not
	// counted by severity tier. It still keeps its real exposure state and is
	// shown; it simply contributes nothing to the number.
	informationalZero bool
}

// Score computes the result for a correlation run.
func Score(res correlate.Result) Result {
	var out Result

	findings := append([]correlate.Finding(nil), res.Findings...)
	sort.SliceStable(findings, func(i, j int) bool { return findingLess(findings[i], findings[j]) })

	// Group per (CVE, component), keeping the reading with the most points.
	// On a tie an UNKNOWN reading wins, so uncertainty is never hidden.
	type key struct{ cve, comp string }
	chosen := map[key]scored{}
	var order []key
	var floor *KEVFloor
	readings := map[key]int{}
	uncertain := map[key]bool{}
	var exposed []scored // every non-clean reading, for counts and actions
	for _, f := range findings {
		f.Exposure = normalizeExposure(f.Exposure)
		// resolved_ratio is over every finding checked, not over the groups.
		out.Checked++
		if f.Exposure != correlate.Unknown {
			out.Resolved++
		}
		s := scoreFinding(f)
		// A zero-weight informational finding (Debian "unimportant", §5.3) is
		// kept out of the severity counts and remediation actions as well as the
		// score: it is reported under "informational", not as scored risk.
		if f.Exposure != correlate.NotExposed && !s.informationalZero {
			exposed = append(exposed, s)
		}
		if floor == nil && confirmedExposed(f.Exposure) && f.KnownExploited != nil && *f.KnownExploited {
			floor = &KEVFloor{CVE: f.CVE, Component: s.comp, Exposure: string(f.Exposure), Floor: kevFloor}
		}
		k := key{f.CVE, s.comp}
		readings[k]++
		if f.Exposure == correlate.Unknown {
			uncertain[k] = true
		}
		prev, ok := chosen[k]
		switch {
		case !ok:
			order = append(order, k)
			chosen[k] = s
		case s.micro > prev.micro, s.micro == prev.micro && f.Exposure == correlate.Unknown && prev.f.Exposure != correlate.Unknown:
			chosen[k] = s
		}
	}

	var live []scored
	cveTier := map[string]int{}
	comps := map[string]*Component{}
	for _, k := range order {
		s := chosen[k]
		s.c.Readings, s.c.Uncertain = readings[k], uncertain[k]
		if s.f.Exposure == correlate.NotExposed {
			continue // contributes 0 and is not listed
		}
		if s.informationalZero {
			// Zero weight: no rank slot, no tail, not in the scored findings
			// (§5.3). It is still surfaced separately with its real exposure
			// state so it stays visible and never reads as clean.
			out.Informational = append(out.Informational, InformationalFinding{
				CVE:       s.f.CVE,
				Component: s.comp,
				Exposure:  string(s.f.Exposure),
				Priority:  s.f.Priority,
			})
			continue
		}
		live = append(live, s)
		c := comps[s.comp]
		if c == nil {
			c = &Component{Name: s.comp}
			comps[s.comp] = c
		}
		c.Findings++
		if p := points(s.micro); p > c.Highest {
			c.Highest = p
		}
	}
	// Counts keep each CVE's highest tier across all its non-clean readings,
	// whichever reading won the points.
	for _, s := range exposed {
		if s.f.CVE != "" && s.tier > cveTier[s.f.CVE] {
			cveTier[s.f.CVE] = s.tier
		}
	}
	for _, t := range cveTier {
		switch t {
		case 3:
			out.Counts.Critical++
		case 2:
			out.Counts.High++
		case 1:
			out.Counts.Medium++
		}
	}

	out.Explain = explain(live, floor, res.EndOfLife)
	out.Components = sortedComponents(comps)
	// Every remediation path correlation reported is kept, not only the one
	// on the reading that won the points.
	out.Actions = actionsFor(exposed)

	seenGap := make(map[string]bool)
	seenAdvisory := make(map[string]bool)
	var advisoryNotes []string
	for _, g := range res.Coverage {
		if g.Advisory {
			out.IncompleteFindings += g.FindingCount
		}
		line := g.Source + ": " + g.Reason
		if g.Blocking() {
			if seenGap[line] {
				continue // collapse identical coverage-gap lines (e.g. one per record)
			}
			seenGap[line] = true
			out.Gaps = append(out.Gaps, line)
			continue
		}
		// Advisory-only gap (e.g. the opt-in CVE Tracker cross-check): surface
		// it as a data-quality note so it is visible, but it never makes the
		// assessment unavailable or drops the OSV/OVAL score.
		note := "cross-check incomplete — " + line
		if g.Source == "nvd" {
			note = "NVD " + g.Reason
		}
		if seenAdvisory[note] {
			continue // collapse identical advisory lines
		}
		seenAdvisory[note] = true
		advisoryNotes = append(advisoryNotes, note)
	}
	out.Unavailable = !res.Assessable || correlate.HasBlockingGap(res.Coverage)
	out.Confidence, out.Notes = confidence(res, out.Resolved, out.Checked)
	out.Notes = append(out.Notes, advisoryNotes...)
	// Release-level notices and the end-of-life flag ride through unchanged: the
	// notice is shown and the card marker is driven even when the scan turns out
	// unavailable, but the floor below never invents a score where there is none.
	out.EndOfLife = res.EndOfLife
	if len(res.Notices) > 0 {
		out.Notices = append([]string(nil), res.Notices...)
	}
	if out.Unavailable {
		out.Score, out.Level, out.Confidence = NoScore, "", ConfidenceLow
		out.Explain.Partial, out.Explain.Final, out.Explain.KEVFloor, out.Explain.EOLFloor = true, NoScore, nil, nil
	} else {
		out.Score, out.Level = out.Explain.Final, LevelFor(out.Explain.Final)
	}
	out.Verdict = VerdictFor(out.Level, out.Unavailable)
	return out
}

// explain keeps one contribution per package (its highest), ranks those and
// applies steps 4-6. Every contribution is listed.
func explain(live []scored, floor *KEVFloor, eol bool) Explain {
	sort.SliceStable(live, func(i, j int) bool {
		if live[i].micro != live[j].micro {
			return live[i].micro > live[j].micro
		}
		if live[i].comp != live[j].comp {
			return live[i].comp < live[j].comp
		}
		return live[i].f.CVE < live[j].f.CVE
	})
	// In this order the first contribution of each package is its highest.
	type rep struct {
		cve  string
		rank int
	}
	head := map[string]rep{}
	var ranked, others []scored
	for _, s := range live {
		if _, ok := head[s.comp]; !ok {
			ranked = append(ranked, s)
			head[s.comp] = rep{cve: s.f.CVE, rank: len(ranked)}
			continue
		}
		others = append(others, s)
	}
	var e Explain
	var top, rest int64 // weightedScale, microScale
	for i, s := range ranked {
		c := s.c
		c.Rank, c.Ranked = i+1, true
		if i < len(rankWeights) {
			c.WeightPercent = int(rankWeights[i])
			top += s.micro * rankWeights[i]
		} else {
			c.WeightPercent = tailPercent
			rest += s.micro
			e.Tail.Count++
		}
		c.Weighted = float64(s.micro*int64(c.WeightPercent)) / weightedScale
		e.Contributions = append(e.Contributions, c)
	}
	for _, s := range others {
		c := s.c
		c.RankedAs, c.RankedAsRank = head[s.comp].cve, head[s.comp].rank
		e.Contributions = append(e.Contributions, c)
	}
	tail := rest * tailPercent // weightedScale
	if limit := int64(tailCapPts) * weightedScale; tail > limit {
		tail, e.Tail.Capped = limit, true
	}
	e.TopPoints = float64(top) / weightedScale
	e.Tail.Sum = points(rest)
	e.Tail.Points = float64(tail) / weightedScale
	// Step 5: round half up, clamp to 100.
	e.Raw = int((top + tail + weightedScale/2) / weightedScale)
	if e.Raw > 100 {
		e.Raw = 100
	}
	e.Final = e.Raw
	if floor != nil && e.Final < floor.Floor {
		e.KEVFloor = floor
		e.Final = floor.Floor
	}
	// Step 6b: end-of-life floor, applied after the KEV floor. A score already
	// at or above the MODERATE floor (computed, or raised by the KEV floor) is
	// left exactly as it is; it only lifts a LOW score up to MODERATE.
	if eol && e.Final < moderateFloor {
		e.EOLFloor = &EOLFloor{Floor: moderateFloor}
		e.Final = moderateFloor
	}
	return e
}

func points(micro int64) float64 { return float64(micro) / microScale }

func findingLess(a, b correlate.Finding) bool {
	if ca, cb := componentOf(a), componentOf(b); ca != cb {
		return ca < cb
	}
	if a.CVE != b.CVE {
		return a.CVE < b.CVE
	}
	if a.SourcePackage != b.SourcePackage {
		return a.SourcePackage < b.SourcePackage
	}
	if a.InstalledVersion != b.InstalledVersion {
		return a.InstalledVersion < b.InstalledVersion
	}
	if a.Exposure != b.Exposure {
		return a.Exposure < b.Exposure
	}
	// Every field that changes the contribution or the explanation breaks
	// ties, so the result never depends on input order.
	if a.Priority != b.Priority {
		return a.Priority < b.Priority
	}
	if ca, cb := cvssKey(a.CVSSBaseScore), cvssKey(b.CVSSBaseScore); ca != cb {
		return ca < cb
	}
	if ka, kb := boolKey(a.KnownExploited), boolKey(b.KnownExploited); ka != kb {
		return ka < kb
	}
	if ra, rb := boolKey(a.RebootRequired), boolKey(b.RebootRequired); ra != rb {
		return ra < rb
	}
	if a.Remediation.Status != b.Remediation.Status {
		return a.Remediation.Status < b.Remediation.Status
	}
	if a.Remediation.Detail != b.Remediation.Detail {
		return a.Remediation.Detail < b.Remediation.Detail
	}
	if a.FixedVersion != b.FixedVersion {
		return a.FixedVersion < b.FixedVersion
	}
	if a.FixedKernelABI != b.FixedKernelABI {
		return a.FixedKernelABI < b.FixedKernelABI
	}
	return a.Source < b.Source
}

// cvssKey orders CVSS values for tie-breaking; nil and NaN get fixed keys so
// the comparison is total.
func cvssKey(c *float64) float64 {
	switch {
	case c == nil:
		return -2
	case math.IsNaN(*c):
		return -1
	}
	return *c
}

func boolKey(b *bool) int {
	switch {
	case b == nil:
		return 0
	case *b:
		return 2
	default:
		return 1
	}
}

// normalizeExposure fails closed: any state outside the seven known values
// (including an empty one) is UNKNOWN.
func normalizeExposure(s correlate.ExposureState) correlate.ExposureState {
	switch s {
	case correlate.NotExposed, correlate.VulnerableFixAvailable, correlate.VulnerableNoFix, correlate.VulnerableDeferred,
		correlate.IgnoredNoFix, correlate.Pending, correlate.Unknown:
		return s
	}
	return correlate.Unknown
}

// componentOf names the component a finding belongs to. A kernel's unsigned
// source, signed image and metapackage ("linux", "linux-signed",
// "linux-meta"; or "linux-hwe-6.8", "linux-signed-hwe-6.8", ...) are one
// component, so a CVE reported under several of them counts once.
// ComponentOf names the component a finding belongs to; see componentOf.
func ComponentOf(f correlate.Finding) string { return componentOf(f) }

func componentOf(f correlate.Finding) string {
	src := f.SourcePackage
	if src == "" {
		return "(unresolved)"
	}
	for _, role := range []string{"linux-signed", "linux-meta"} {
		if src == role {
			return "linux"
		}
		if strings.HasPrefix(src, role+"-") {
			return "linux-" + strings.TrimPrefix(src, role+"-")
		}
	}
	return src
}

// noFixState reports the states where no fix exists yet (step 2 no-fix
// factor). UNKNOWN is not one of them and is never discounted.
func noFixState(s correlate.ExposureState) bool {
	switch s {
	case correlate.VulnerableNoFix, correlate.VulnerableDeferred, correlate.IgnoredNoFix, correlate.Pending:
		return true
	}
	return false
}

// informationalAffected reports the known affected states the Debian
// "unimportant" zero-weight / negligible rule applies to (§5.3). UNKNOWN is
// excluded (it keeps the uncertainty floor) and so is PENDING (Debian never
// produces it), so an uncertain finding is never discounted.
func informationalAffected(s correlate.ExposureState) bool {
	switch s {
	case correlate.VulnerableFixAvailable, correlate.VulnerableNoFix, correlate.VulnerableDeferred, correlate.IgnoredNoFix:
		return true
	}
	return false
}

func confirmedExposed(s correlate.ExposureState) bool {
	switch s {
	case correlate.VulnerableFixAvailable, correlate.VulnerableNoFix, correlate.VulnerableDeferred,
		correlate.IgnoredNoFix, correlate.Pending:
		return true
	}
	return false
}

// baseFor implements step 1: the Canonical priority, else the NVD CVSS band,
// else the uncertainty floor. An UNKNOWN exposure never lowers a known
// severity; it only raises an unassessable one to the floor.
func baseFor(f correlate.Finding) (base int, source string, tier int) {
	base, source, tier, _ = baseDetail(f)
	return base, source, tier
}

// baseDetail is baseFor plus the severity base the uncertainty floor
// replaced (0 when it replaced none).
func baseDetail(f correlate.Finding) (base int, source string, tier, severityBase int) {
	base, source, tier = uncertainBase, "uncertainty floor", 0
	switch strings.ToLower(strings.TrimSpace(f.Priority)) {
	case "critical":
		base, source, tier = 55, "priority", 3
	case "high":
		base, source, tier = 35, "priority", 2
	case "medium":
		base, source, tier = 15, "priority", 1
	case "low":
		base, source = 5, "priority"
	case "negligible":
		base, source = 2, "priority"
	default:
		if c := f.CVSSBaseScore; c != nil {
			switch {
			case *c >= 9.0 && *c <= 10.0:
				base, source, tier = 55, "cvss", 3
			case *c >= 7.0 && *c < 9.0:
				base, source, tier = 35, "cvss", 2
			case *c >= 4.0 && *c < 7.0:
				base, source, tier = 15, "cvss", 1
			case *c >= 0.1 && *c < 4.0:
				base, source = 5, "cvss"
			}
		}
	}
	if f.Exposure == correlate.Unknown && base < uncertainBase {
		if source != "uncertainty floor" {
			severityBase = base
		}
		base, source = uncertainBase, "uncertainty floor"
	}
	return base, source, tier, severityBase
}

// remediationPercent is the step 2 remediation multiplier in percent.
func remediationPercent(s correlate.RemediationStatus) int64 {
	switch s {
	case correlate.RemediationPublishedNotEnabled:
		return 110
	case correlate.RemediationRequiresPro, correlate.RemediationNoVerifiedPath:
		return 115
	default: // AVAILABLE_APT, UNKNOWN and anything unrecognized: neutral
		return 100
	}
}

// cvssUsed returns the CVSS value a base came from (directly, or as the
// severity the uncertainty floor replaced).
func cvssUsed(f correlate.Finding, source string, severityBase int) *float64 {
	if f.CVSSBaseScore == nil {
		return nil
	}
	_, src, _, _ := baseDetail(correlate.Finding{Priority: f.Priority, CVSSBaseScore: f.CVSSBaseScore, Exposure: correlate.VulnerableFixAvailable})
	if src != "cvss" || (source != "cvss" && severityBase == 0) {
		return nil
	}
	v := *f.CVSSBaseScore
	return &v
}

func scoreFinding(f correlate.Finding) scored {
	s := scored{f: f, comp: componentOf(f)}
	base, source, tier, severityBase := baseDetail(f)
	s.tier = tier
	kev := int64(100)
	if f.KnownExploited != nil && *f.KnownExploited {
		kev = 200
	}
	// Debian "unimportant" (§5.3). The finding keeps its real exposure state;
	// this only adjusts its weight, and only under guarded conditions so no
	// uncertain or KEV-listed finding is ever discounted:
	//   - UNKNOWN keeps the uncertainty floor (handled by baseDetail; no change);
	//   - KEV-listed is never informational (normal scoring, KEV floor applies);
	//   - a known affected state with KEV checked and not listed is zero weight;
	//   - a known affected state with KEV not checked is scored negligible (2),
	//     never zero.
	if f.Informational && informationalAffected(f.Exposure) {
		kevListed := f.KnownExploited != nil && *f.KnownExploited
		switch {
		case kevListed:
			// KEV overrides unimportant: fall through to normal scoring.
		case f.KnownExploited != nil:
			s.informationalZero = true
		default:
			base, source, tier, severityBase = 2, "debian: unimportant, KEV not checked", 0, 0
			s.tier = 0
		}
	}
	rem := remediationPercent(f.Remediation.Status)
	reboot := int64(100)
	if f.RebootRequired != nil && *f.RebootRequired {
		reboot = 105
	}
	noFix := int64(100)
	if noFixState(f.Exposure) {
		noFix = noFixPercent
	}
	s.c = Contribution{
		CVE: f.CVE, Component: s.comp, Exposure: string(f.Exposure), Priority: f.Priority,
		BaseSource: source, Base: base, SeverityBase: severityBase, CVSS: cvssUsed(f, source, severityBase), KEVPercent: int(kev), RemediationPercent: int(rem), RebootPercent: int(reboot), NoFixPercent: int(noFix),
		Remediation: string(f.Remediation.Status),
	}
	if s.c.CVSS != nil {
		s.c.CVSSSource, s.c.CVSSVersion, s.c.CVSSMetricType = f.CVSSSource, f.CVSSVersion, f.CVSSMetricType
	}
	if f.Exposure == correlate.NotExposed {
		return s
	}
	if s.informationalZero {
		s.c.Points = 0 // zero weight (§5.3); micro stays 0
		return s
	}
	// Steps 2-3: multipliers in order (KEV, remediation, reboot, no-fix),
	// then the cap.
	s.micro = int64(base) * kev * rem * reboot * noFix
	if limit := int64(findingCapPts) * microScale; s.micro > limit {
		s.micro, s.c.Capped = limit, true
	}
	s.c.Points = points(s.micro)
	return s
}

// confidence implements the ordered table in docs/scoring.md §Uncertainty
// never means clean. The first matching condition wins.
func confidence(res correlate.Result, resolved, checked int) (string, []string) {
	fresh := map[string]correlate.FeedFreshness{}
	for _, ff := range res.Freshness {
		fresh[ff.Source] = ff
	}
	var notes []string
	stale, unconfirmed := false, false
	// The primary feeds whose freshness gates confidence are named by the
	// correlation run (Ubuntu: osv, oval; Debian: debian-tracker, debian-osv),
	// falling back to the Ubuntu pair when unset so that behaviour is unchanged.
	primaries := res.PrimarySources
	if len(primaries) == 0 {
		primaries = []string{"osv", "oval"}
	}
	primary := make(map[string]bool, len(primaries))
	for _, src := range primaries {
		primary[src] = true
		ff, ok := fresh[src]
		switch {
		case !ok || strings.TrimSpace(ff.FetchedAt) == "":
			unconfirmed = true
			notes = append(notes, fmt.Sprintf("freshness of %s data could not be confirmed", src))
		case ff.Stale:
			stale = true
			notes = append(notes, fmt.Sprintf("%s data is stale (last fetched %s)", src, ff.FetchedAt))
		}
	}
	for _, ff := range res.Freshness {
		if !primary[ff.Source] && ff.Stale {
			notes = append(notes, fmt.Sprintf("%s data is stale (last fetched %s)", ff.Source, ff.FetchedAt))
		}
	}
	if checked > 0 {
		// resolved/checked < 0.70 and < 0.90, in integers.
		if resolved*100 < 70*checked {
			return ConfidenceLow, append(notes, "less than 70% of findings were resolved to a definite state")
		}
		if resolved*100 < 90*checked {
			return ConfidenceMedium, append(notes, "less than 90% of findings were resolved to a definite state")
		}
	}
	// No findings is not evidence of coverage: HIGH needs confirmed, fresh
	// primary feeds.
	if stale || unconfirmed {
		return ConfidenceMedium, notes
	}
	return ConfidenceHigh, notes
}

func sortedComponents(m map[string]*Component) []Component {
	out := make([]Component, 0, len(m))
	for _, c := range m {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Highest != out[j].Highest {
			return out[i].Highest > out[j].Highest
		}
		if out[i].Findings != out[j].Findings {
			return out[i].Findings > out[j].Findings
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// actionsFor groups remediation per component, status and fix evidence.
func actionsFor(readings []scored) []Action {
	type key struct{ comp, status, version, abi string }
	cves := map[key]map[string]bool{}
	findings := map[key]int{}
	detail := map[key]map[string]bool{}
	var order []key
	for _, s := range readings {
		k := key{s.comp, string(s.f.Remediation.Status), s.f.FixedVersion, s.f.FixedKernelABI}
		if _, ok := cves[k]; !ok {
			cves[k] = map[string]bool{}
			detail[k] = map[string]bool{}
			order = append(order, k)
		}
		if d := s.f.Remediation.Detail; d != "" {
			detail[k][d] = true
		}
		findings[k]++
		if s.f.CVE != "" {
			cves[k][s.f.CVE] = true
		}
	}
	out := make([]Action, 0, len(order))
	for _, k := range order {
		out = append(out, Action{CVEIDs: sortedKeys(cves[k]), Component: k.comp, Status: k.status, FixedVersion: k.version, FixedKernelABI: k.abi, Details: sortedKeys(detail[k]), CVEs: len(cves[k]), Findings: findings[k]})
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch {
		case a.Findings != b.Findings:
			return a.Findings > b.Findings
		case a.Component != b.Component:
			return a.Component < b.Component
		case a.Status != b.Status:
			return a.Status < b.Status
		case a.FixedKernelABI != b.FixedKernelABI:
			return a.FixedKernelABI < b.FixedKernelABI
		default:
			return a.FixedVersion < b.FixedVersion
		}
	})
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}
