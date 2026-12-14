package feeds

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jotadcc/hfai/internal/cache"
)

const (
	nvdFirstYear     = 2002
	nvdGapPageSize   = 2000
	nvdGapSpacing    = 6 * time.Second
	nvdProbeLimit    = 25
	nvdStateSchema   = 2
	nvdOverlaySchema = 1
	nvdStateName     = "manifest.json"
	nvdOverlayName   = "modified-overlay.jsonl"
)

type NVDUpdateState struct {
	SchemaVersion       int               `json:"schema_version"`
	LastUpdate          string            `json:"last_update"`
	Years               []string          `json:"years"`
	YearHashes          map[string]string `json:"year_hashes"`
	ModifiedHash        string            `json:"modified_hash,omitempty"`
	RecentHash          string            `json:"recent_hash,omitempty"`
	CoveredUntil        string            `json:"covered_until,omitempty"`
	YearFileSHA256      map[string]string `json:"year_file_sha256,omitempty"`
	coveredUntilPresent bool
}

type NVDUpdateOptions struct {
	Now      time.Time
	Out      io.Writer
	Log      io.Writer
	Full     bool
	Progress NVDProgress
}

// NVDProgress receives progress updates for downloads and API requests.
type NVDProgress interface {
	Start(label, unit string, total int64)
	Update(done, total int64)
	Clear()
	Finish()
	Abort()
}
type nvdProgressKey struct{}
type nvdSummaryKey struct{}

func nvdProgress(ctx context.Context) NVDProgress {
	p, _ := ctx.Value(nvdProgressKey{}).(NVDProgress)
	return p
}

type NVDUpdateSummary struct {
	Incremental, UpToDate, GapUpdate          bool
	CVEsApplied                               int
	YearsUpdated, YearsUnchanged, YearsFailed []string
	EstimatedBytes, BytesDownloaded           int64
	CachePath                                 string
}
type nvdDescriptor struct {
	raw  []byte
	meta nvdMeta
}
type overlayDelta struct {
	ups   map[string]NVDSeverity
	rej   []string
	times map[string]time.Time
}

func (c *Client) nvdCachePath() string { return filepath.Join(c.cache.Root(), "nvd") }
func (c *Client) nvdPublishedDir() (string, bool) {
	r := c.nvdCachePath()
	n := readPointer(r, nvdCurrentName)
	if n == "" {
		return r, false
	}
	d := filepath.Join(r, n)
	st, e := os.Stat(d)
	if e != nil || !st.IsDir() {
		return r, false
	}
	return d, true
}
func (c *Client) loadNVDState() (*NVDUpdateState, error) {
	d, gen := c.nvdPublishedDir()
	return loadNVDStateAt(d, gen)
}
func loadNVDStateAt(d string, generation bool) (*NVDUpdateState, error) {
	n := nvdStateName
	if !generation {
		n = "update-state.json"
	}
	data, e := os.ReadFile(filepath.Join(d, n))
	if e != nil {
		return nil, e
	}
	var raw struct {
		*NVDUpdateState
		CoveredUntil   json.RawMessage `json:"covered_until"`
		YearFileSHA256 json.RawMessage `json:"year_file_sha256"`
	}
	s := &NVDUpdateState{}
	raw.NVDUpdateState = s
	if e = json.Unmarshal(data, &raw); e != nil {
		return nil, e
	}
	if raw.CoveredUntil != nil {
		s.coveredUntilPresent = true
		if string(raw.CoveredUntil) == "null" || json.Unmarshal(raw.CoveredUntil, &s.CoveredUntil) != nil || s.CoveredUntil == "" {
			return nil, fmt.Errorf("invalid NVD covered_until")
		}
		if _, e = time.Parse(time.RFC3339, s.CoveredUntil); e != nil {
			return nil, fmt.Errorf("invalid NVD covered_until: %w", e)
		}
	}
	if raw.YearFileSHA256 != nil {
		if string(raw.YearFileSHA256) == "null" || json.Unmarshal(raw.YearFileSHA256, &s.YearFileSHA256) != nil {
			return nil, fmt.Errorf("invalid NVD year_file_sha256")
		}
	}
	if e = validateNVDState(s, generation); e != nil {
		return nil, e
	}
	if generation {
		for _, year := range s.Years {
			path := filepath.Join(d, "nvdcve-2.0-"+year+".meta")
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("read NVD metadata for %s: %w", year, err)
			}
			meta, err := parseNVDMeta(data)
			if err != nil {
				return nil, fmt.Errorf("parse NVD metadata for %s: %w", year, err)
			}
			if !strings.EqualFold(meta.hash, s.YearHashes[year]) {
				return nil, fmt.Errorf("NVD metadata hash mismatch for %s", year)
			}
		}
		entries, err := os.ReadDir(d)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if year, ok := nvdYearFromBlobName(entry.Name()); ok && !entry.IsDir() {
				if _, listed := s.YearHashes[year]; !listed {
					return nil, fmt.Errorf("unlisted NVD year blob %s", year)
				}
			}
		}
	}
	return s, nil
}

func validateNVDState(s *NVDUpdateState, generation bool) error {
	schema := 1 // The pre-generation update-state.json format.
	if generation {
		schema = nvdStateSchema
	}
	if s.SchemaVersion != schema {
		return fmt.Errorf("invalid NVD state schema %d", s.SchemaVersion)
	}
	if _, err := time.Parse(time.RFC3339, s.LastUpdate); err != nil {
		return fmt.Errorf("invalid NVD last_update: %w", err)
	}
	if len(s.Years) == 0 {
		return fmt.Errorf("NVD state has no years")
	}
	seen := make(map[string]bool, len(s.Years))
	for _, year := range s.Years {
		if len(year) != 4 || strings.Trim(year, "0123456789") != "" || seen[year] {
			return fmt.Errorf("invalid or duplicate NVD year %q", year)
		}
		seen[year] = true
		if generation && strings.TrimSpace(s.YearHashes[year]) == "" {
			return fmt.Errorf("missing NVD year hash for %s", year)
		}
	}
	if generation {
		maxYear := nvdFirstYear - 1
		for _, year := range s.Years {
			y, _ := strconv.Atoi(year) // Years were validated above.
			if y > maxYear {
				maxYear = y
			}
		}
		for year := nvdFirstYear; year <= maxYear; year++ {
			if !seen[strconv.Itoa(year)] {
				return fmt.Errorf("NVD manifest lists no feed for %d; run 'hfai update --full'", year)
			}
		}
	}
	for year, hash := range s.YearHashes {
		if !seen[year] {
			return fmt.Errorf("unlisted NVD year hash for %s", year)
		}
		decoded, err := hex.DecodeString(hash)
		if err != nil || len(decoded) != sha256.Size {
			return fmt.Errorf("invalid NVD year hash for %s", year)
		}
	}
	for year, hash := range s.YearFileSHA256 {
		decoded, err := hex.DecodeString(hash)
		if !seen[year] || err != nil || len(decoded) != sha256.Size {
			return fmt.Errorf("invalid NVD file hash for %s", year)
		}
	}
	return nil
}
func fetchNVDDescriptor(c *Client, ctx context.Context, name string) (nvdDescriptor, bool) {
	b, status, e := c.cache.Get(ctx, "nvd", trimSlash(c.NVDFeedURL)+"/"+name+".meta", 0)
	if e != nil || status != 200 {
		return nvdDescriptor{}, false
	}
	m, e := parseNVDMeta(b)
	return nvdDescriptor{b, m}, e == nil
}
func (c *Client) fetchNVDMeta(ctx context.Context, name string) (nvdMeta, bool) {
	d, ok := fetchNVDDescriptor(c, ctx, name)
	return d.meta, ok
}

func (c *Client) errIfNoUsableNVD() error {
	if _, ok := c.nvdPublishedDir(); ok {
		return nil
	}
	if len(c.presentNVDYears()) > 0 {
		return nil
	}
	return fmt.Errorf("feeds: NVD update left no usable database")
}

func (c *Client) UpdateNVD(ctx context.Context, o NVDUpdateOptions) (result NVDUpdateSummary, resultErr error) {
	if o.Progress != nil {
		ctx = context.WithValue(ctx, nvdProgressKey{}, o.Progress)
		defer o.Progress.Abort()
	}
	lock, err := AcquireNVDUpdateLock(c.cache.Root())
	if err != nil {
		return NVDUpdateSummary{}, err
	}
	defer lock.Close()
	if o.Out == nil {
		o.Out = io.Discard
	}
	if o.Log != nil {
		summary := o.Out
		o.Out = o.Log
		ctx = context.WithValue(ctx, nvdSummaryKey{}, summary)
		defer func() {
			if resultErr == nil {
				if !result.UpToDate {
					c.printNVDSummary(summary, result)
				}
			}
		}()
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if e := os.MkdirAll(c.nvdCachePath(), 0o755); e != nil {
		return NVDUpdateSummary{}, e
	}
	c.gcNVD(false)
	base, gen := c.nvdPublishedDir()
	var state *NVDUpdateState
	var stateErr error
	if !o.Full {
		state, stateErr = loadNVDStateAt(base, gen)
	}
	if !o.Full && stateErr != nil && (gen || !os.IsNotExist(stateErr)) {
		return NVDUpdateSummary{}, fmt.Errorf("NVD manifest unreadable; run hfai update --full: %w", stateErr)
	}
	years := c.presentNVDYears()
	if o.Full || !gen {
		if o.Full {
			state = nil
			base = ""
		}
		return c.fullNVD(ctx, o.Out, o.Now, base, state, years)
	}
	var covered time.Time
	err = nil
	if !state.coveredUntilPresent {
		covered, err = time.Parse(time.RFC3339, state.LastUpdate)
		if err != nil {
			return NVDUpdateSummary{}, fmt.Errorf("invalid NVD update timestamp: %w", err)
		}
		covered = covered.Add(-24 * time.Hour)
	} else {
		covered, err = time.Parse(time.RFC3339, state.CoveredUntil)
		if err != nil {
			return NVDUpdateSummary{}, fmt.Errorf("invalid NVD covered_until; run hfai update --full: %w", err)
		}
	}
	// A published generation always has an overlay, including an empty one.
	if !nvdOverlayPresentAt(base) {
		return NVDUpdateSummary{}, fmt.Errorf("NVD overlay missing; run hfai update --full")
	}
	if _, err := loadNVDOverlayAt(base); err != nil {
		return NVDUpdateSummary{}, fmt.Errorf("NVD overlay unreadable; run hfai update --full: %w", err)
	}
	start := covered
	repairs := map[string]nvdDescriptor{}
	for _, y := range state.Years {
		name := "nvdcve-2.0-" + y
		raw, e := os.ReadFile(filepath.Join(base, name+".meta"))
		m, me := parseNVDMeta(raw)
		body, be := os.ReadFile(filepath.Join(base, name+".json.gz"))
		valid := e == nil && me == nil && be == nil && int64(len(body)) == m.gzSize
		if valid {
			hash := sha256.Sum256(body)
			if expected := state.YearFileSHA256[y]; expected != "" {
				valid = hex.EncodeToString(hash[:]) == expected
			} else {
				_, e = parseNVDGzip(body, map[string]bool{}, &m)
				valid = e == nil
			}
		}
		if !valid {
			d, ok := fetchNVDDescriptor(c, ctx, name)
			if !ok {
				return c.nvdIncrementalError(ctx, o.Out, fmt.Errorf("metadata unavailable for year %s", y))
			}
			t, e := time.Parse(time.RFC3339, d.meta.lastModified)
			if e != nil {
				return c.nvdIncrementalError(ctx, o.Out, fmt.Errorf("invalid metadata time for year %s; run hfai update --full", y))
			}
			if t.Before(start) {
				start = t
			}
			repairs[y] = d
		}
	}
	age := int(o.Now.Sub(covered).Hours() / 24)
	chunks := int((o.Now.Sub(start) + 30*24*time.Hour - 1) / (30 * 24 * time.Hour))
	if chunks < 1 {
		chunks = 1
	}
	fmt.Fprintf(o.Out, "NVD database is %d days old; fetching CVE changes since %s from the NVD API (at least %d requests, about %ds) — no yearly feeds are downloaded unless missing or corrupt.\n", age, start.UTC().Format("2006-01-02"), chunks, (chunks-1)*6)
	sum := NVDUpdateSummary{Incremental: true, GapUpdate: true, CachePath: c.nvdCachePath()}
	cursor := start
	seen := map[string]time.Time{}
	// Repairs prune old overlay entries, so publish only after the entire replay
	// succeeds. Ordinary incremental runs continue to publish each chunk.
	var staged *overlayDelta
	pagesSeen := 0
	if len(repairs) > 0 {
		staged = &overlayDelta{ups: map[string]NVDSeverity{}}
	}
	for i := 0; i < chunks; i++ {
		if i > 0 {
			spacing := nvdGapSpacing
			if c.NVDAPIKey != "" {
				spacing = time.Second
			}
			sleep := c.NVDGapSleep
			if sleep != nil {
				if e := sleep(ctx, spacing); e != nil {
					return c.nvdIncrementalError(ctx, o.Out, e)
				}
			} else {
				t := time.NewTimer(spacing)
				select {
				case <-ctx.Done():
					t.Stop()
					return NVDUpdateSummary{}, ctx.Err()
				case <-t.C:
				}
			}
		}
		end := cursor.Add(30 * 24 * time.Hour)
		if end.After(o.Now) || i == chunks-1 {
			end = o.Now
		}
		if o.Progress != nil {
			o.Progress.Clear()
		}
		fmt.Fprintf(o.Out, "NVD API chunk %d/%d through %s\n", i+1, chunks, end.UTC().Format(time.RFC3339))
		if o.Progress != nil {
			o.Progress.Start(fmt.Sprintf("NVD API chunk %d/%d, page", i+1, chunks), "steps", 1)
		}
		queryStart := cursor
		if i > 0 {
			queryStart = queryStart.Add(time.Hour)
		}
		ctx = context.WithValue(ctx, gapProgressKey{}, gapProgress{chunk: i, chunks: chunks, pagesSeen: pagesSeen})
		delta, count, downloaded, e := c.fetchNVDGap(ctx, o.Out, queryStart, end)
		pagesSeen += (count + nvdGapPageSize - 1) / nvdGapPageSize
		if count == 0 {
			pagesSeen++
		}
		if o.Progress != nil {
			if e == nil {
				o.Progress.Finish()
			} else {
				o.Progress.Abort()
			}
		}
		if e != nil {
			return c.nvdIncrementalError(ctx, o.Out, e)
		}
		for id, tm := range delta.times {
			if old, ok := seen[id]; ok && !tm.After(old) {
				delete(delta.ups, id)
				for j, rejected := range delta.rej {
					if rejected == id {
						delta.rej = append(delta.rej[:j], delta.rej[j+1:]...)
						break
					}
				}
			} else {
				seen[id] = tm
			}
		}
		if staged != nil {
			for id, v := range delta.ups {
				staged.ups[id] = v
				for j, rejected := range staged.rej {
					if rejected == id {
						staged.rej = append(staged.rej[:j], staged.rej[j+1:]...)
						break
					}
				}
			}
			for _, id := range delta.rej {
				delete(staged.ups, id)
				staged.rej = append(staged.rej, id)
			}
			delta = staged
		}
		sum.CVEsApplied += count
		sum.BytesDownloaded += downloaded
		if staged != nil && i < chunks-1 {
			cursor = end
			continue
		}
		updatedAt := o.Now
		if end.Before(o.Now) {
			updatedAt = end
		}
		sum, e = c.publishNVDDeltaWithRepairs(ctx, o.Out, end, updatedAt, base, state, state.Years, delta, repairs, sum)
		if e != nil {
			return c.nvdIncrementalError(ctx, o.Out, e)
		}
		base, _ = c.nvdPublishedDir()
		state, e = c.loadNVDState()
		if e != nil {
			return sum, e
		}
		repairs = nil
		cursor = end
	}
	if sum.CVEsApplied == 0 {
		sum.UpToDate = true
		fmt.Fprintf(o.Out, "NVD database is up to date (no CVE changes since %s).\n", start.UTC().Format("2006-01-02"))
		if summary, ok := ctx.Value(nvdSummaryKey{}).(io.Writer); ok {
			fmt.Fprintf(summary, "NVD database is up to date (no CVE changes since %s).\n", start.UTC().Format("2006-01-02"))
		}
	}
	return sum, nil

}
func (c *Client) fullNVD(ctx context.Context, out io.Writer, now time.Time, base string, prev *NVDUpdateState, cached []string) (NVDUpdateSummary, error) {
	s := NVDUpdateSummary{CachePath: c.nvdCachePath()}
	set := map[int]bool{}
	for y := nvdFirstYear; y <= now.Year(); y++ {
		set[y] = true
	}
	for _, v := range cached {
		if y, e := strconv.Atoi(v); e == nil {
			set[y] = true
		}
	}
	desc := map[string]nvdDescriptor{}
	for y := now.Year() + 1; y <= now.Year()+nvdProbeLimit; y++ {
		d, ok := fetchNVDDescriptor(c, ctx, "nvdcve-2.0-"+strconv.Itoa(y))
		if !ok {
			break
		}
		set[y] = true
		desc[strconv.Itoa(y)] = d
	}
	maxYear := nvdFirstYear - 1
	for y := range set {
		if y > maxYear {
			maxYear = y
		}
	}
	for y := nvdFirstYear; y <= maxYear; y++ {
		set[y] = true
	}
	years := make([]string, 0, len(set))
	for y := range set {
		years = append(years, strconv.Itoa(y))
	}
	sort.Strings(years)
	for _, y := range years {
		if _, ok := desc[y]; ok {
			continue
		}
		d, ok := fetchNVDDescriptor(c, ctx, "nvdcve-2.0-"+y)
		if !ok {
			s.YearsFailed = append(s.YearsFailed, y)
		} else {
			desc[y] = d
		}
	}
	if len(s.YearsFailed) > 0 {
		return s, fmt.Errorf("feeds: NVD update: required yearly metadata unavailable: %v", s.YearsFailed)
	}
	var delta *overlayDelta
	var deltaTimes []string
	modifiedHash, recentHash := "", ""
	if md, ok := fetchNVDDescriptor(c, ctx, "nvdcve-2.0-modified"); ok {
		if ups, rej, err := c.fetchNVDModified(ctx, "nvdcve-2.0-modified", md.meta); err == nil {
			modifiedHash = md.meta.hash
			if rd, recentOK := fetchNVDDescriptor(c, ctx, "nvdcve-2.0-recent"); recentOK {
				if ru, rr, recentErr := c.fetchNVDModified(ctx, "nvdcve-2.0-recent", rd.meta); recentErr == nil {
					ups, rej = mergeNVDOverlayDeltas(ru, rr, ups, rej)
					recentHash = rd.meta.hash
					deltaTimes = append(deltaTimes, rd.meta.lastModified)
				}
			}
			delta = &overlayDelta{ups: ups, rej: rej}
			deltaTimes = append(deltaTimes, md.meta.lastModified)
		}
	}
	covered := now
	for _, d := range desc {
		deltaTimes = append(deltaTimes, d.meta.lastModified)
	}
	for _, timestamp := range deltaTimes {
		t, err := time.Parse(time.RFC3339, timestamp)
		if err != nil {
			return s, fmt.Errorf("invalid feed metadata time: %w", err)
		}
		if t.Before(covered) {
			covered = t
		}
	}
	return c.publishNVD(ctx, out, now, covered, base, prev, years, desc, delta, modifiedHash, recentHash, s)
}
func (c *Client) publishNVDDelta(ctx context.Context, out io.Writer, now time.Time, base string, prev *NVDUpdateState, years []string, delta *overlayDelta, mh, rh string, s NVDUpdateSummary) (NVDUpdateSummary, error) {
	return c.publishNVDDeltaWithRepairs(ctx, out, now, now, base, prev, years, delta, nil, s)
}
func (c *Client) publishNVDDeltaWithRepairs(ctx context.Context, out io.Writer, now, updatedAt time.Time, base string, prev *NVDUpdateState, years []string, delta *overlayDelta, repairs map[string]nvdDescriptor, s NVDUpdateSummary) (NVDUpdateSummary, error) {
	set := map[string]bool{}
	maxYear := nvdFirstYear - 1
	for _, y := range years {
		set[y] = true
		if year, err := strconv.Atoi(y); err == nil && year > maxYear {
			maxYear = year
		}
	}
	desc := map[string]nvdDescriptor{}
	for y, d := range repairs {
		desc[y] = d
	}
	needed := map[string]bool{}
	for y := range nvdRecordYears(delta.ups, delta.rej) {
		if !set[y] && c.yearInUpdateRange(y, now) {
			year, _ := strconv.Atoi(y)
			needed[y] = true
			for intermediate := maxYear + 1; intermediate < year; intermediate++ {
				needed[strconv.Itoa(intermediate)] = true
			}
		}
	}
	missing := make([]string, 0, len(needed))
	for y := range needed {
		missing = append(missing, y)
	}
	sort.Strings(missing)
	for _, y := range missing {
		d, x := fetchNVDDescriptor(c, ctx, "nvdcve-2.0-"+y)
		if !x {
			s.YearsFailed = append(s.YearsFailed, y)
		} else {
			set[y] = true
			desc[y] = d
		}
	}
	if len(s.YearsFailed) > 0 {
		return s, fmt.Errorf("yearly metadata unavailable: %v", s.YearsFailed)
	}
	all := make([]string, 0, len(set))
	for y := range set {
		all = append(all, y)
	}
	sort.Strings(all)
	return c.publishNVD(ctx, out, updatedAt, now, base, prev, all, desc, delta, "", "", s)
}

func (c *Client) publishNVD(ctx context.Context, out io.Writer, now, covered time.Time, base string, prev *NVDUpdateState, years []string, desc map[string]nvdDescriptor, delta *overlayDelta, mh, rh string, s NVDUpdateSummary) (NVDUpdateSummary, error) {
	root := c.nvdCachePath()
	stage, e := os.MkdirTemp(root, "staging-")
	if e != nil {
		return s, e
	}
	gen := "gen-" + strings.TrimPrefix(filepath.Base(stage), "staging-")
	done := false
	defer func() {
		if !done {
			_ = os.RemoveAll(stage)
		}
	}()
	changed := map[string]bool{}
	yh := map[string]string{}
	var toDownload []string
	var planned int64
	for _, y := range years {
		d, ok := desc[y]
		if !ok {
			if b, e := os.ReadFile(filepath.Join(base, "nvdcve-2.0-"+y+".meta")); e == nil {
				if m, x := parseNVDMeta(b); x == nil {
					d, ok = nvdDescriptor{b, m}, true
				}
			}
		}
		if !ok {
			continue
		}
		old := ""
		if prev != nil {
			old = prev.YearHashes[y]
		}
		reuse := old != "" && old == d.meta.hash
		if s.Incremental {
			_, refresh := desc[y]
			reuse = !refresh
		}
		if base == root && c.legacyYearHash(y) == d.meta.hash {
			reuse = true
		}
		if !reuse {
			toDownload = append(toDownload, y)
			planned += d.meta.gzSize
		}
	}
	fmt.Fprintf(out, "NVD database: %d of %d yearly feeds to download (about %s) into %s\n", len(toDownload), len(years), humanBytes(planned), s.CachePath)
	for _, y := range years {
		d, ok := desc[y]
		if !ok {
			if b, e := os.ReadFile(filepath.Join(base, "nvdcve-2.0-"+y+".meta")); e == nil {
				m, x := parseNVDMeta(b)
				if x == nil {
					d = nvdDescriptor{b, m}
					ok = true
				}
			}
		}
		if !ok {
			d, ok = fetchNVDDescriptor(c, ctx, "nvdcve-2.0-"+y)
		}
		if !ok {
			s.YearsFailed = append(s.YearsFailed, y)
			continue
		}
		yh[y] = d.meta.hash
		old := ""
		if prev != nil {
			old = prev.YearHashes[y]
		}
		reuse := old != "" && old == d.meta.hash
		if s.Incremental {
			_, refresh := desc[y]
			reuse = !refresh
		}
		if base == root && c.legacyYearHash(y) == d.meta.hash {
			reuse = true
		}
		var reuseErr error
		if reuse && base == root {
			reuseErr = copyLegacyNVDYear(base, stage, y, d.raw)
		} else if reuse {
			reuseErr = copyNVDYear(base, stage, y)
		}
		if reuse && reuseErr != nil && s.Incremental {
			return s, fmt.Errorf("copy year %s: %w", y, reuseErr)
		}
		if reuse && reuseErr == nil {
			s.YearsUnchanged = appendUnique(s.YearsUnchanged, y)
			continue
		}
		changed[y] = true
		s.EstimatedBytes += d.meta.gzSize
		p := nvdProgress(ctx)
		if p == nil {
			fmt.Fprintf(out, "  %s (%s) ... ", y, humanBytes(d.meta.gzSize))
		}
		if p != nil {
			p.Start("NVD "+y+fmt.Sprintf(" feed %d/%d", len(s.YearsUpdated)+len(s.YearsUnchanged)+1, len(years)), "bytes", d.meta.gzSize)
		}
		if e := c.downloadNVDYear(ctx, stage, y, d); e != nil {
			if p != nil {
				p.Abort()
				fmt.Fprintf(out, "  %s (%s) ... ", y, humanBytes(d.meta.gzSize))
			}
			s.YearsFailed = append(s.YearsFailed, y)
			fmt.Fprintf(out, "failed: %v\n", e)
		} else {
			if p != nil {
				p.Finish()
				fmt.Fprintf(out, "  %s (%s) ... ", y, humanBytes(d.meta.gzSize))
			}
			s.YearsUpdated = append(s.YearsUpdated, y)
			s.BytesDownloaded += d.meta.gzSize
			fmt.Fprintln(out, "done")
		}
	}
	if len(s.YearsFailed) > 0 {
		if ctx.Value(nvdSummaryKey{}) == nil {
			c.printNVDSummary(out, s)
		}
		return s, fmt.Errorf("yearly feed download failed: %v", s.YearsFailed)
	}
	ov := map[string]*NVDSeverity{}
	if s.Incremental && !nvdOverlayPresentAt(base) {
		return s, fmt.Errorf("NVD overlay missing; run hfai update --full")
	}
	if old, e := loadNVDOverlayAt(base); e != nil && s.Incremental {
		return s, fmt.Errorf("NVD overlay unreadable; run hfai update --full: %w", e)
	} else if e == nil && prev != nil {
		for id, v := range old {
			m := nvdCVEYear.FindStringSubmatch(id)
			if m == nil || !changed[nvdFeedYear(m[1])] {
				ov[id] = v
			}
		}
	}
	if delta != nil {
		for id, v := range delta.ups {
			x := v
			ov[id] = &x
		}
		for _, id := range delta.rej {
			ov[id] = nil
		}
	}
	if e := writeNVDOverlayAt(stage, ov); e != nil {
		return s, e
	}
	hashes := map[string]string{}
	for _, y := range years {
		b, e := os.ReadFile(filepath.Join(stage, "nvdcve-2.0-"+y+".json.gz"))
		if e != nil {
			return s, e
		}
		h := sha256.Sum256(b)
		hashes[y] = hex.EncodeToString(h[:])
	}

	st := NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.UTC().Format(time.RFC3339), CoveredUntil: covered.UTC().Format(time.RFC3339), Years: years, YearHashes: yh, YearFileSHA256: hashes}

	if e := writeJSONSync(filepath.Join(stage, nvdStateName), st); e != nil {
		return s, e
	}
	if e := syncTree(stage); e != nil {
		return s, e
	}
	if e := os.Rename(stage, filepath.Join(root, gen)); e != nil {
		return s, e
	}
	old := readPointer(root, nvdCurrentName)
	if old != "" && old != gen {
		if e := writePointer(root, nvdPreviousName, old); e != nil {
			return s, e
		}
	}
	if e := writeCurrent(root, gen); e != nil {
		return s, e
	}
	done = true
	c.gcNVD(true)
	if ctx.Value(nvdSummaryKey{}) == nil {
		c.printNVDSummary(out, s)
	}
	return s, nil
}
func (c *Client) downloadNVDYear(ctx context.Context, dir, y string, d nvdDescriptor) error {
	n := "nvdcve-2.0-" + y
	if p := nvdProgress(ctx); p != nil {
		var reported int64
		ctx = cache.WithProgress(ctx, func(done, total int64) {
			if d.meta.gzSize > 0 {
				total = d.meta.gzSize
			}
			if total > 0 && done > total {
				done = total
			}
			if done < reported {
				done = reported
			} else {
				reported = done
			}
			if total <= 0 {
				total = d.meta.gzSize
			}
			p.Update(done, total)
		})
	}
	b, status, e := c.cache.Get(ctx, "nvd", trimSlash(c.NVDFeedURL)+"/"+n+".json.gz", c.NVDUpdateTimeout)
	if e != nil || status != 200 {
		if e == nil {
			e = fmt.Errorf("HTTP %d", status)
		}
		return e
	}
	if _, e = parseNVDGzip(b, map[string]bool{}, &d.meta); e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(dir, n+".json.gz"), b, 0o644); e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(dir, n+".meta"), d.raw, 0o644); e != nil {
		return e
	}
	f, e := os.OpenFile(filepath.Join(dir, n+".index.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if e != nil {
		return e
	}
	_, e = writeNVDIndex(f, b, d.raw, d.meta.hash, nil)
	ce := f.Close()
	if e != nil {
		return e
	}
	return ce
}
func copyNVDYear(a, b, y string) error {
	for _, x := range []string{".json.gz", ".meta"} {
		n := "nvdcve-2.0-" + y + x
		if e := linkCopy(filepath.Join(a, n), filepath.Join(b, n)); e != nil {
			return e
		}
	}
	name := "nvdcve-2.0-" + y
	raw, err := os.ReadFile(filepath.Join(a, name+".meta"))
	if err != nil {
		return err
	}
	m, err := parseNVDMeta(raw)
	if err != nil {
		return err
	}
	body, err := os.ReadFile(filepath.Join(a, name+".json.gz"))
	if err != nil {
		return err
	}
	if f, e := os.Open(filepath.Join(a, name+".index.jsonl")); e == nil {
		_, e = readNVDIndex(f, m.hash, raw, len(body), map[string]bool{})
		f.Close()
		if e == nil {
			return linkCopy(filepath.Join(a, name+".index.jsonl"), filepath.Join(b, name+".index.jsonl"))
		}
	}
	f, err := os.OpenFile(filepath.Join(b, name+".index.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	_, err = writeNVDIndex(f, body, raw, m.hash, nil)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func copyLegacyNVDYear(src, dst, year string, descriptor []byte) error {
	name := "nvdcve-2.0-" + year
	if err := linkCopy(filepath.Join(src, name+".json.gz"), filepath.Join(dst, name+".json.gz")); err != nil {
		return err
	}
	if err := linkCopy(filepath.Join(src, name+".index.jsonl"), filepath.Join(dst, name+".index.jsonl")); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dst, name+".meta"), descriptor, 0o644)
}
func linkCopy(a, b string) error {
	if e := os.Link(a, b); e == nil {
		return nil
	}
	in, e := os.Open(a)
	if e != nil {
		return e
	}
	defer in.Close()
	out, e := os.OpenFile(b, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if e != nil {
		return e
	}
	_, e = io.Copy(out, in)
	if e == nil {
		e = out.Sync()
	}
	ce := out.Close()
	if e != nil {
		return e
	}
	return ce
}
func (c *Client) legacyYearHash(y string) string {
	_, h, e := c.cache.LoadCached(nvdYearRequest(c, y))
	if e != nil {
		return ""
	}
	return h
}
func appendUnique(a []string, v string) []string {
	for _, x := range a {
		if x == v {
			return a
		}
	}
	return append(a, v)
}
func writeJSONSync(p string, v any) error {
	f, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if e != nil {
		return e
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	e = enc.Encode(v)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	return ce
}
func syncDir(p string) error {
	f, e := os.Open(p)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func syncTree(p string) error {
	e := filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		f, oerr := os.Open(path)
		if oerr != nil {
			return oerr
		}
		serr := f.Sync()
		_ = f.Close()
		return serr
	})
	if e != nil {
		return e
	}
	return syncDir(p)
}
func writeCurrent(root, n string) error {
	return writePointer(root, nvdCurrentName, n)
}
func (c *Client) gcNVD(legacy bool) {
	f, ok := c.tryLockNVDExclusive()
	if !ok {
		return
	}
	defer func() { _ = UnlockNVD(f); _ = f.Close() }()
	r := c.nvdCachePath()
	keep := c.nvdKeepGens()
	es, _ := os.ReadDir(r)
	for _, x := range es {
		n := x.Name()
		if x.IsDir() && (strings.HasPrefix(n, "staging-") || (strings.HasPrefix(n, "gen-") && !keep[n])) {
			_ = os.RemoveAll(filepath.Join(r, n))
		}
		if legacy && !x.IsDir() && n != nvdCurrentName && n != nvdPreviousName && (strings.HasPrefix(n, "nvdcve-2.0-") || n == "update-state.json" || n == nvdOverlayName) {
			_ = os.Remove(filepath.Join(r, n))
		}
	}
}

type gapProgressKey struct{}
type gapProgress struct{ chunk, chunks, pagesSeen int }

// fetchNVDGap collects and validates every page before publishing anything.
func (c *Client) fetchNVDGap(ctx context.Context, out io.Writer, last, now time.Time) (*overlayDelta, int, int64, error) {
	type page struct {
		Total           *int              `json:"totalResults"`
		Start           *int              `json:"startIndex"`
		Results         *int              `json:"resultsPerPage"`
		Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
	}
	type record struct {
		modified time.Time
		severity NVDSeverity
		rejected bool
	}
	records := map[string]record{}
	total, requests, index := -1, 0, 0
	var downloaded int64
	spacing := nvdGapSpacing
	header := map[string]string(nil)
	if c.NVDAPIKey != "" {
		spacing = time.Second // NVD permits 50 requests per 30 seconds with a key.
		header = map[string]string{"apiKey": c.NVDAPIKey}
	}
	sleep := c.NVDGapSleep
	if sleep == nil {
		sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	for {
		u, err := url.Parse(c.NVDBaseURL)
		if err != nil {
			return nil, 0, 0, err
		}
		q := u.Query()
		q.Set("lastModStartDate", last.Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000Z"))
		q.Set("lastModEndDate", now.UTC().Format("2006-01-02T15:04:05.000Z"))
		q.Set("resultsPerPage", strconv.Itoa(nvdGapPageSize))
		q.Set("startIndex", strconv.Itoa(index))
		u.RawQuery = q.Encode()
		var body []byte
		for attempt := 0; ; attempt++ {
			if requests > 0 {
				if err := sleep(ctx, spacing); err != nil {
					return nil, 0, 0, err
				}
			}
			var status int
			body, status, err = c.cache.GetOnceWithHeaders(ctx, "nvd", u.String(), c.NVDUpdateTimeout, header)
			requests++
			if (status == 429 || status == 503) && attempt == 0 {
				continue
			}
			if err != nil || status != 200 {
				if status != 0 {
					return nil, 0, 0, fmt.Errorf("HTTP %d", status)
				}
				return nil, 0, 0, fmt.Errorf("request failed: %w", err)
			}
			break
		}
		downloaded += int64(len(body))
		var p page
		if err := json.Unmarshal(body, &p); err != nil {
			return nil, 0, 0, fmt.Errorf("invalid API response")
		}
		if p.Total == nil || p.Start == nil || p.Results == nil || p.Vulnerabilities == nil || *p.Total < 0 || *p.Start != index || *p.Results < 0 {
			return nil, 0, 0, fmt.Errorf("invalid API pagination")
		}
		if total < 0 {
			total = *p.Total

			pages := (total + nvdGapPageSize - 1) / nvdGapPageSize
			if pages == 0 {
				pages = 1
			}
			if p := nvdProgress(ctx); p != nil {
				p.Clear()
			}
			fmt.Fprintf(out, "Applying %d modified CVEs (%d requests, about %ds)...\n", total, pages, (pages-1)*int(spacing/time.Second))
		}
		if p := nvdProgress(ctx); p != nil {
			pages := (total + nvdGapPageSize - 1) / nvdGapPageSize
			if pages < 1 {
				pages = 1
			}
			done := index/nvdGapPageSize + 1
			if g, ok := ctx.Value(gapProgressKey{}).(gapProgress); ok {
				remaining := pages - done
				average := (g.pagesSeen + pages + g.chunk) / (g.chunk + 1)
				remaining += (g.chunks - g.chunk - 1) * average
				if timed, ok := p.(interface{ SetETA(time.Duration) }); ok {
					timed.SetETA(time.Duration(remaining) * spacing)
				}
			}
			p.Update(int64(done), int64(pages))
		}
		if *p.Total != total || len(p.Vulnerabilities) != min(nvdGapPageSize, total-index) || (*p.Results < len(p.Vulnerabilities) || *p.Results > nvdGapPageSize) {
			return nil, 0, 0, fmt.Errorf("inconsistent API pagination")
		}
		count := 0
		err = parseNVDRecordsWithTime(bytes.NewReader(body), func(id, status, modified string, severity NVDSeverity, has bool) error {
			count++
			tm, err := time.Parse(time.RFC3339Nano, modified)
			if err != nil {
				tm, err = time.Parse("2006-01-02T15:04:05.999999999", modified)
			}
			if err != nil {
				return fmt.Errorf("invalid lastModified")
			}
			if old, ok := records[id]; !ok || tm.After(old.modified) {
				records[id] = record{tm, severity, status == "Rejected" || !has}
			}
			return nil
		})
		if err != nil || count != len(p.Vulnerabilities) {
			return nil, 0, 0, fmt.Errorf("invalid API records")
		}
		index += len(p.Vulnerabilities)
		if index == total {
			break
		}
	}
	u := map[string]NVDSeverity{}
	var r []string
	for id, v := range records {
		if v.rejected {
			r = append(r, id)
		} else {
			u[id] = v.severity
		}
	}
	times := map[string]time.Time{}
	for id, v := range records {
		times[id] = v.modified
	}
	return &overlayDelta{ups: u, rej: r, times: times}, total, downloaded, nil
}

func (c *Client) fetchNVDModified(ctx context.Context, n string, m nvdMeta) (map[string]NVDSeverity, []string, error) {
	b, s, e := c.cache.Get(ctx, "nvd", trimSlash(c.NVDFeedURL)+"/"+n+".json.gz", c.NVDUpdateTimeout)
	if e != nil || s != 200 {
		if e == nil {
			e = fmt.Errorf("HTTP %d", s)
		}
		return nil, nil, e
	}
	return parseNVDModified(b, &m)
}
func parseNVDModified(b []byte, m *nvdMeta) (map[string]NVDSeverity, []string, error) {
	if m != nil && int64(len(b)) != m.gzSize {
		return nil, nil, fmt.Errorf("NVD gzip size mismatch")
	}
	g, e := gzip.NewReader(bytes.NewReader(b))
	if e != nil {
		return nil, nil, e
	}
	defer g.Close()
	h := sha256.New()
	cr := &countReader{r: io.TeeReader(g, h)}
	u := map[string]NVDSeverity{}
	var r []string
	e = parseNVDRecords(cr, func(id, status string, s NVDSeverity, has bool) error {
		if status == "Rejected" || !has {
			r = append(r, id)
		} else {
			u[id] = s
		}
		return nil
	})
	if e != nil {
		return nil, nil, e
	}
	if m != nil && (cr.n != m.size || hex.EncodeToString(h.Sum(nil)) != m.hash) {
		return nil, nil, fmt.Errorf("NVD uncompressed size or checksum mismatch")
	}
	return u, r, nil
}
func mergeNVDOverlayDeltas(bu map[string]NVDSeverity, br []string, ou map[string]NVDSeverity, or []string) (map[string]NVDSeverity, []string) {
	u := map[string]NVDSeverity{}
	r := map[string]bool{}
	for _, x := range br {
		r[x] = true
	}
	for x, s := range bu {
		u[x] = s
		delete(r, x)
	}
	for x, s := range ou {
		u[x] = s
		delete(r, x)
	}
	for _, x := range or {
		r[x] = true
		delete(u, x)
	}
	rr := make([]string, 0, len(r))
	for x := range r {
		rr = append(rr, x)
	}
	sort.Strings(rr)
	return u, rr
}
func nvdRecordYears(u map[string]NVDSeverity, r []string) map[string]bool {
	o := map[string]bool{}
	add := func(x string) {
		if m := nvdCVEYear.FindStringSubmatch(x); m != nil {
			o[nvdFeedYear(m[1])] = true
		}
	}
	for x := range u {
		add(x)
	}
	for _, x := range r {
		add(x)
	}
	return o
}
func (c *Client) yearInUpdateRange(y string, n time.Time) bool {
	x, e := strconv.Atoi(y)
	return e == nil && x >= nvdFirstYear && x <= n.Year()+nvdProbeLimit
}
func (c *Client) nvdBaseIntact(ys []string) bool {
	for _, y := range ys {
		if !c.hasNVDYearBlob(y) {
			return false
		}
	}
	_, e := c.loadNVDOverlay()
	return e == nil
}
func (c *Client) printNVDSummary(w io.Writer, s NVDUpdateSummary) {
	fmt.Fprintf(w, "NVD update complete: %d updated, %d unchanged, %d failed; %s downloaded; cache %s\n", len(s.YearsUpdated), len(s.YearsUnchanged), len(s.YearsFailed), humanBytes(s.BytesDownloaded), s.CachePath)
}

type nvdOverlayLine struct {
	Schema   int          `json:"schema,omitempty"`
	Source   string       `json:"source,omitempty"`
	ID       string       `json:"id,omitempty"`
	Score    *NVDSeverity `json:"severity,omitempty"`
	Rejected bool         `json:"rejected,omitempty"`
	Count    int          `json:"count,omitempty"`
	Checksum string       `json:"checksum,omitempty"`
}

var errCorruptNVDOverlay = errors.New("corrupt NVD incremental overlay")

func (c *Client) loadNVDOverlay() (map[string]*NVDSeverity, error) {
	d, _ := c.nvdPublishedDir()
	return loadNVDOverlayAt(d)
}
func loadNVDOverlayAt(d string) (map[string]*NVDSeverity, error) {
	o := map[string]*NVDSeverity{}
	f, e := os.Open(filepath.Join(d, nvdOverlayName))
	if errors.Is(e, os.ErrNotExist) {
		return o, nil
	}
	if e != nil {
		return nil, e
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	h := sha256.New()
	count := 0
	first, end := true, false
	for s.Scan() {
		line := append([]byte{}, s.Bytes()...)
		var v nvdOverlayLine
		if json.Unmarshal(line, &v) != nil || end {
			return nil, errCorruptNVDOverlay
		}
		if first {
			if v.Schema != nvdOverlaySchema || v.Source != "nvd-overlay" {
				return nil, errCorruptNVDOverlay
			}
			first = false
		} else if v.Checksum != "" {
			if v.Count != count || v.Checksum != hex.EncodeToString(h.Sum(nil)) {
				return nil, errCorruptNVDOverlay
			}
			end = true
		} else {
			if v.ID == "" || (v.Score == nil && !v.Rejected) {
				return nil, errCorruptNVDOverlay
			}
			if v.Rejected {
				o[v.ID] = nil
			} else {
				x := *v.Score
				o[v.ID] = &x
			}
			count++
			h.Write(line)
			h.Write([]byte{'\n'})
		}
	}
	if s.Err() != nil || !end {
		return nil, errCorruptNVDOverlay
	}
	return o, nil
}
func writeNVDOverlayAt(d string, o map[string]*NVDSeverity) error {
	ids := make([]string, 0, len(o))
	for x := range o {
		ids = append(ids, x)
	}
	sort.Strings(ids)
	f, e := os.OpenFile(filepath.Join(d, nvdOverlayName), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if e != nil {
		return e
	}
	h := sha256.New()
	e = json.NewEncoder(f).Encode(nvdOverlayLine{Schema: nvdOverlaySchema, Source: "nvd-overlay"})
	enc := json.NewEncoder(io.MultiWriter(f, h))
	for _, x := range ids {
		if e == nil {
			e = enc.Encode(nvdOverlayLine{ID: x, Score: o[x], Rejected: o[x] == nil})
		}
	}
	if e == nil {
		e = json.NewEncoder(f).Encode(nvdOverlayLine{Count: len(ids), Checksum: hex.EncodeToString(h.Sum(nil))})
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	return ce
}
func (c *Client) writeNVDOverlay(o map[string]*NVDSeverity) error {
	d, _ := c.nvdPublishedDir()
	_ = os.Remove(filepath.Join(d, nvdOverlayName))
	return writeNVDOverlayAt(d, o)
}
func (c *Client) nvdOverlayPresent() bool {
	d, _ := c.nvdPublishedDir()
	return nvdOverlayPresentAt(d)
}
func nvdOverlayPresentAt(d string) bool {
	s, e := os.Stat(filepath.Join(d, nvdOverlayName))
	return e == nil && s.Mode().IsRegular()
}
func trimSlash(s string) string { return strings.TrimRight(s, "/") }
func humanBytes(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	d, e := int64(1024), 0
	for v := n / 1024; v >= 1024; v /= 1024 {
		d *= 1024
		e++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(d), "KMGTPE"[e])
}

func (c *Client) nvdIncrementalError(ctx context.Context, out io.Writer, err error) (NVDUpdateSummary, error) {
	if ctx.Err() != nil {
		return NVDUpdateSummary{}, ctx.Err()
	}
	fmt.Fprintf(out, "NVD API unavailable (%v). The most recently published NVD database was left unchanged and hfai scan keeps using it. Try again later, or run 'hfai update --full' to rebuild from the yearly feeds.\n", err)
	return NVDUpdateSummary{}, err
}
