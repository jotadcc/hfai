package feeds

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"sort"
	"time"

	"github.com/jotadcc/hfai/internal/correlate"
)

var nvdCVEYear = regexp.MustCompile(`^CVE-([0-9]{4})-[0-9]{4,}$`)

// nvdEnrichable reports whether a finding is a candidate for NVD severity: it is
// exposed, has no Canonical priority and no CVSS score yet.
func nvdEnrichable(f correlate.Finding) bool {
	return f.Exposure != correlate.NotExposed && f.Priority == "" && f.CVSSBaseScore == nil
}

// nvdFeedYear maps older CVE identifiers to the first published yearly feed.
func nvdFeedYear(year string) string {
	if year < "2002" {
		return "2002"
	}
	return year
}

// EnrichNVD adds CVSS severity to findings that lack vendor data, reading only
// the local NVD base built by hfai update — it performs no NVD network I/O
// (docs/architecture.md: scan never fetches NVD). Each year's scores come from
// the local compact index (rebuilt from the validated .gz if needed); the
// modified/recent overlay built by an incremental update overrides them. A year
// with no usable local data is reported as an advisory-only coverage gap and its
// findings stay at the uncertainty floor.
func (c *Client) EnrichNVD(ctx context.Context, res *correlate.Result) {
	years := map[string]map[string]bool{}
	for _, f := range res.Findings {
		if !nvdEnrichable(f) {
			continue
		}
		m := nvdCVEYear.FindStringSubmatch(f.CVE)
		if m == nil {
			continue
		}
		if years[nvdFeedYear(m[1])] == nil {
			years[nvdFeedYear(m[1])] = map[string]bool{}
		}
		years[nvdFeedYear(m[1])][f.CVE] = true
	}
	if len(years) == 0 {
		return
	}
	// Scans pin immutable generations; publication atomically swaps the pointer,
	// so scans do not need the update lock.
	if lk, err := c.lockNVDShared(); err == nil {
		defer func() { _ = UnlockNVD(lk); _ = lk.Close() }()
	} else {
		res.Coverage = append(res.Coverage, correlate.CoverageGap{Source: "nvd", Reason: fmt.Sprintf("could not lock the local NVD database (%v); severity may be incomplete if an update runs at the same time", err), Advisory: true})
	}
	dir, gen := c.nvdPublishedDir()
	c.enrichNVDAt(dir, gen, years, res)
}

func (c *Client) enrichNVDAt(dir string, generation bool, years map[string]map[string]bool, res *correlate.Result) {
	overlay, err := loadNVDOverlayAt(dir)
	if err != nil {
		res.Coverage = append(res.Coverage, correlate.CoverageGap{Source: "nvd", Reason: fmt.Sprintf("incremental overlay unreadable (%v); not applying cached NVD severity. Run 'hfai update --full' to rebuild it", err), Advisory: true})
		return
	}
	st, stateErr := loadNVDStateAt(dir, generation)
	if stateErr != nil && (generation || !os.IsNotExist(stateErr)) {
		res.Coverage = append(res.Coverage, correlate.CoverageGap{Source: "nvd", Reason: fmt.Sprintf("manifest unreadable (%v); not applying cached NVD severity. Run 'hfai update --full' to rebuild it", stateErr), Advisory: true})
		return
	}
	if (generation || (st != nil && (st.ModifiedHash != "" || st.CoveredUntil != ""))) && !nvdOverlayPresentAt(dir) {
		// An applied incremental overlay is gone; yearly scores may predate
		// withdrawals or updates that lived only in that overlay.
		res.Coverage = append(res.Coverage, correlate.CoverageGap{Source: "nvd", Reason: "incremental overlay is missing; not applying cached NVD severity. Run 'hfai update --full' to rebuild it", Advisory: true})
		return
	}
	if generation && len(c.presentNVDYears()) == 0 {
		res.Coverage = append(res.Coverage, correlate.CoverageGap{Source: "nvd", Reason: "local generation has no usable yearly feeds; not applying cached NVD severity. Run 'hfai update --full' to rebuild it", Advisory: true})
		return
	}
	keys := make([]string, 0, len(years))
	for y := range years {
		keys = append(keys, y)
	}
	sort.Strings(keys)
	scoresByYear := map[string]map[string]NVDSeverity{}
	for _, y := range keys {
		scores, ok, yearErr := c.localNVDYearAt(dir, generation, y, years[y])
		if !ok {
			// Overlay entries can still cover some of this year's findings even
			// when the yearly base is missing; only count the ones nothing covers.
			count := 0
			for cve := range years[y] {
				if _, has := overlay[cve]; !has {
					count++
				}
			}
			if count > 0 {
				reason := fmt.Sprintf("the local NVD database is missing or has a damaged feed for %s (%d findings); run 'hfai update' to repair it", y, count)
				if yearErr != nil && !os.IsNotExist(yearErr) {
					reason = fmt.Sprintf("the local NVD database is missing or has a damaged feed for %s (%d findings): %v; run 'hfai update' to repair it", y, count, yearErr)
				}
				if !generation && len(c.presentNVDYears()) == 0 {
					reason = fmt.Sprintf("severity unavailable for %d findings (%v); they stay at the uncertainty floor", count, errNoLocalNVDBase)
				}
				res.Coverage = append(res.Coverage, correlate.CoverageGap{Source: "nvd", Reason: reason, Advisory: true, FindingCount: count})
			}
			continue
		}
		scoresByYear[y] = scores
	}
	for i := range res.Findings {
		f := &res.Findings[i]
		if !nvdEnrichable(*f) {
			continue
		}
		if ov, ok := overlay[f.CVE]; ok {
			if ov == nil {
				continue
			}
			applyNVDScore(f, *ov)
			continue
		}
		m := nvdCVEYear.FindStringSubmatch(f.CVE)
		if m == nil {
			continue
		}
		if s, ok := scoresByYear[nvdFeedYear(m[1])][f.CVE]; ok {
			applyNVDScore(f, s)
		}
	}
}

func applyNVDScore(f *correlate.Finding, s NVDSeverity) {
	v := s.Score
	f.CVSSBaseScore = &v
	f.CVSSSource = "nvd"
	f.CVSSVersion = s.Version
	f.CVSSMetricType = s.Type
}

// NVDLocalBaseStatus reports whether a local NVD base or published generation exists and whether
// it is stale (no update-state file, or coverage is older than
// eight days). It performs no network I/O. A base exists
// when a generation is published or at least one validated legacy yearly feed
// is present. A damaged generation is reported as stale.
func (c *Client) NVDLocalBaseStatus(now time.Time) (exists, stale bool) {
	exists = len(c.presentNVDYears()) > 0
	if !exists {
		_, generation := c.nvdPublishedDir()
		return generation, true
	}
	if dir, generation := c.nvdPublishedDir(); generation {
		if !nvdOverlayPresentAt(dir) {
			return true, true
		}
		if _, err := loadNVDOverlayAt(dir); err != nil {
			return true, true
		}
	}
	state, err := c.loadNVDState()
	if err != nil || state == nil || state.LastUpdate == "" {
		return true, true
	}
	timestamp := state.CoveredUntil
	if !state.coveredUntilPresent {
		timestamp = state.LastUpdate
	}
	last, perr := time.Parse(time.RFC3339, timestamp)
	if perr != nil {
		return true, true
	}
	return true, now.Sub(last) > 8*24*time.Hour
}
