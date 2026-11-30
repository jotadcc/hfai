package feeds

import (
	"context"
	"fmt"
	"regexp"
	"sort"

	"github.com/jotadcc/hfai/internal/correlate"
)

var nvdCVEYear = regexp.MustCompile(`^CVE-([0-9]{4})-[0-9]{4,}$`)

// EnrichNVD adds severity only where the correlated finding lacks vendor data.
func (c *Client) EnrichNVD(ctx context.Context, res *correlate.Result) {
	years := map[string]map[string]bool{}
	for _, f := range res.Findings {
		if f.Exposure == correlate.NotExposed || f.Priority != "" || f.CVSSBaseScore != nil {
			continue
		}
		m := nvdCVEYear.FindStringSubmatch(f.CVE)
		if m == nil {
			continue
		}
		if years[m[1]] == nil {
			years[m[1]] = map[string]bool{}
		}
		years[m[1]][f.CVE] = true
	}
	keys := make([]string, 0, len(years))
	for y := range years {
		keys = append(keys, y)
	}
	sort.Strings(keys)
	for _, y := range keys {
		scores, fr, err := c.FetchNVDYear(ctx, y, years[y])
		shared := fr.ToFeedFreshness()
		res.Freshness = append(res.Freshness, correlate.FeedFreshness{Source: shared.Source + "-" + y, FetchedAt: shared.FetchedAt, Stale: shared.Stale})
		if !fr.Available || scores == nil {
			count := 0
			for _, f := range res.Findings {
				if years[y][f.CVE] && f.Exposure != correlate.NotExposed && f.Priority == "" && f.CVSSBaseScore == nil {
					count++
				}
			}
			res.Coverage = append(res.Coverage, correlate.CoverageGap{Source: "nvd", Reason: fmt.Sprintf("severity unavailable for %d findings (%v); they stay at the uncertainty floor", count, err), Advisory: true})
			continue
		}
		if err != nil {
			res.Coverage = append(res.Coverage, correlate.CoverageGap{Source: "nvd", Reason: fmt.Sprintf("refresh failed; using cached %s data: %v", y, err), Advisory: true})
		}
		for i := range res.Findings {
			f := &res.Findings[i]
			if f.Exposure == correlate.NotExposed || f.Priority != "" || f.CVSSBaseScore != nil {
				continue
			}
			if s, ok := scores[f.CVE]; ok {
				v := s.Score
				f.CVSSBaseScore = &v
				f.CVSSSource = "nvd"
				f.CVSSVersion = s.Version
				f.CVSSMetricType = s.Type
			}
		}
	}
}
