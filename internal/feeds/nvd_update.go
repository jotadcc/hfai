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
)

const (
	nvdFirstYear      = 2002
	nvdModifiedWindow = 8 * 24 * time.Hour
	nvdGapMaxAge      = 90 * 24 * time.Hour
	nvdGapMaxCVEs     = 30000
	nvdGapPageSize    = 2000
	nvdGapSpacing     = 6 * time.Second
	nvdProbeLimit     = 25
	nvdStateSchema    = 2
	nvdOverlaySchema  = 1
	nvdStateName      = "manifest.json"
	nvdOverlayName    = "modified-overlay.jsonl"
)

type NVDUpdateState struct {
	SchemaVersion int               `json:"schema_version"`
	LastUpdate    string            `json:"last_update"`
	Years         []string          `json:"years"`
	YearHashes    map[string]string `json:"year_hashes"`
	ModifiedHash  string            `json:"modified_hash,omitempty"`
	RecentHash    string            `json:"recent_hash,omitempty"`
}

type NVDUpdateOptions struct {
	Now time.Time
	Out io.Writer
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
	ups map[string]NVDSeverity
	rej []string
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
	f, e := os.Open(filepath.Join(d, n))
	if e != nil {
		return nil, e
	}
	defer f.Close()
	var s NVDUpdateState
	if e = json.NewDecoder(f).Decode(&s); e != nil {
		return nil, e
	}
	return &s, nil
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

func (c *Client) UpdateNVD(ctx context.Context, o NVDUpdateOptions) (NVDUpdateSummary, error) {
	if o.Out == nil {
		o.Out = io.Discard
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if e := os.MkdirAll(c.nvdCachePath(), 0o755); e != nil {
		return NVDUpdateSummary{}, e
	}
	c.gcNVD(false)
	base, gen := c.nvdPublishedDir()
	state, _ := c.loadNVDState()
	years := c.presentNVDYears()
	if gen && state != nil && state.LastUpdate != "" && c.nvdBaseIntact(state.Years) {
		if last, e := time.Parse(time.RFC3339, state.LastUpdate); e == nil {
			age := o.Now.Sub(last)
			if age <= nvdModifiedWindow {
				return c.incrementalNVD(ctx, o.Out, o.Now, base, state, years)
			}
			if age <= nvdGapMaxAge {
				fmt.Fprintf(o.Out, "NVD database is %d days old (older than the 8-day modified feed). Applying CVE changes since then through the NVD API instead of re-downloading the yearly feeds.\n", int(age.Hours()/24))
				// Snapshot feed hashes before the API query so an unchanged feed cannot
				// overwrite newer API results on the next incremental update.
				modifiedHash, recentHash := state.ModifiedHash, state.RecentHash
				if d, ok := fetchNVDDescriptor(c, ctx, "nvdcve-2.0-modified"); ok {
					modifiedHash = d.meta.hash
				}
				if d, ok := fetchNVDDescriptor(c, ctx, "nvdcve-2.0-recent"); ok {
					recentHash = d.meta.hash
				}
				delta, count, bytes, err := c.fetchNVDGap(ctx, o.Out, last, o.Now)
				if ctx.Err() != nil {
					return NVDUpdateSummary{}, ctx.Err()
				}
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return NVDUpdateSummary{}, err
				}
				if err == nil {
					sum := NVDUpdateSummary{Incremental: true, GapUpdate: true, CVEsApplied: count, BytesDownloaded: bytes, CachePath: c.nvdCachePath(), YearsUnchanged: append([]string{}, years...)}
					return c.publishNVDDelta(ctx, o.Out, o.Now, base, state, years, delta, modifiedHash, recentHash, sum)
				}
				fmt.Fprintf(o.Out, "NVD API gap update unavailable (%v); downloading changed yearly feeds instead.\n", err)
			}
		}
	}
	if state != nil {
		if last, err := time.Parse(time.RFC3339, state.LastUpdate); err == nil && o.Now.Sub(last) > nvdModifiedWindow {
			fmt.Fprintf(o.Out, "NVD database is %d days old; re-checking all yearly feeds.\n", int(o.Now.Sub(last).Hours()/24))
		}
	}
	return c.fullNVD(ctx, o.Out, o.Now, base, state, years)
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
	modifiedHash, recentHash := "", ""
	if md, ok := fetchNVDDescriptor(c, ctx, "nvdcve-2.0-modified"); ok {
		if ups, rej, err := c.fetchNVDModified(ctx, "nvdcve-2.0-modified", md.meta); err == nil {
			modifiedHash = md.meta.hash
			if rd, recentOK := fetchNVDDescriptor(c, ctx, "nvdcve-2.0-recent"); recentOK {
				if ru, rr, recentErr := c.fetchNVDModified(ctx, "nvdcve-2.0-recent", rd.meta); recentErr == nil {
					ups, rej = mergeNVDOverlayDeltas(ru, rr, ups, rej)
					recentHash = rd.meta.hash
				}
			}
			delta = &overlayDelta{ups, rej}
		}
	}
	return c.publishNVD(ctx, out, now, base, prev, years, desc, delta, modifiedHash, recentHash, s)
}
func (c *Client) incrementalNVD(ctx context.Context, out io.Writer, now time.Time, base string, prev *NVDUpdateState, years []string) (NVDUpdateSummary, error) {
	s := NVDUpdateSummary{Incremental: true, CachePath: c.nvdCachePath(), YearsUnchanged: append([]string{}, years...)}
	md, ok := fetchNVDDescriptor(c, ctx, "nvdcve-2.0-modified")
	if !ok {
		return s, c.errIfNoUsableNVD()
	}
	rd, rok := fetchNVDDescriptor(c, ctx, "nvdcve-2.0-recent")
	if md.meta.hash == prev.ModifiedHash && (!rok || rd.meta.hash == prev.RecentHash) && c.nvdBaseIntact(years) {
		s.UpToDate = true
		fmt.Fprintf(out, "NVD database is already up to date; nothing to download (%s).\n", s.CachePath)
		c.gcNVD(true)
		return s, nil
	}
	u, r, e := c.fetchNVDModified(ctx, "nvdcve-2.0-modified", md.meta)
	if e != nil {
		return s, c.errIfNoUsableNVD()
	}
	s.BytesDownloaded += md.meta.gzSize
	if rok {
		if ru, rr, x := c.fetchNVDModified(ctx, "nvdcve-2.0-recent", rd.meta); x == nil {
			u, r = mergeNVDOverlayDeltas(ru, rr, u, r)
			s.BytesDownloaded += rd.meta.gzSize
		}
	}
	rh := ""
	if rok {
		rh = rd.meta.hash
	}
	return c.publishNVDDelta(ctx, out, now, base, prev, years, &overlayDelta{u, r}, md.meta.hash, rh, s)
}

func (c *Client) publishNVDDelta(ctx context.Context, out io.Writer, now time.Time, base string, prev *NVDUpdateState, years []string, delta *overlayDelta, mh, rh string, s NVDUpdateSummary) (NVDUpdateSummary, error) {
	set := map[string]bool{}
	for _, y := range years {
		set[y] = true
	}
	desc := map[string]nvdDescriptor{}
	for y := range nvdRecordYears(delta.ups, delta.rej) {
		if !set[y] && c.yearInUpdateRange(y, now) {
			d, x := fetchNVDDescriptor(c, ctx, "nvdcve-2.0-"+y)
			if !x {
				s.YearsFailed = append(s.YearsFailed, y)
			} else {
				set[y] = true
				desc[y] = d
			}
		}
	}
	if len(s.YearsFailed) > 0 {
		return s, c.errIfNoUsableNVD()
	}
	all := make([]string, 0, len(set))
	for y := range set {
		all = append(all, y)
	}
	sort.Strings(all)
	return c.publishNVD(ctx, out, now, base, prev, all, desc, delta, mh, rh, s)
}

func (c *Client) publishNVD(ctx context.Context, out io.Writer, now time.Time, base string, prev *NVDUpdateState, years []string, desc map[string]nvdDescriptor, delta *overlayDelta, mh, rh string, s NVDUpdateSummary) (NVDUpdateSummary, error) {
	root := c.nvdCachePath()
	id := fmt.Sprintf("%d-%d", now.UnixNano(), os.Getpid())
	stage := filepath.Join(root, "staging-"+id)
	gen := "gen-" + id
	if e := os.Mkdir(stage, 0o755); e != nil {
		return s, e
	}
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
		reuse := old == d.meta.hash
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
		reuse := old == d.meta.hash
		if base == root && c.legacyYearHash(y) == d.meta.hash {
			reuse = true
		}
		var reuseErr error
		if reuse && base == root {
			reuseErr = copyLegacyNVDYear(base, stage, y, d.raw)
		} else if reuse {
			reuseErr = copyNVDYear(base, stage, y)
		}
		if reuse && reuseErr == nil {
			s.YearsUnchanged = appendUnique(s.YearsUnchanged, y)
			continue
		}
		changed[y] = true
		s.EstimatedBytes += d.meta.gzSize
		fmt.Fprintf(out, "  %s (%s) ... ", y, humanBytes(d.meta.gzSize))
		if e := c.downloadNVDYear(ctx, stage, y, d); e != nil {
			s.YearsFailed = append(s.YearsFailed, y)
			fmt.Fprintf(out, "failed: %v\n", e)
		} else {
			s.YearsUpdated = append(s.YearsUpdated, y)
			s.BytesDownloaded += d.meta.gzSize
			fmt.Fprintln(out, "done")
		}
	}
	if len(s.YearsFailed) > 0 {
		c.printNVDSummary(out, s)
		return s, c.errIfNoUsableNVD()
	}
	ov := map[string]*NVDSeverity{}
	if old, e := loadNVDOverlayAt(base); e == nil {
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
	st := NVDUpdateState{nvdStateSchema, now.UTC().Format(time.RFC3339), years, yh, mh, rh}
	if delta == nil && prev != nil {
		st.ModifiedHash = prev.ModifiedHash
		st.RecentHash = prev.RecentHash
	}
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
	c.printNVDSummary(out, s)
	return s, nil
}
func (c *Client) downloadNVDYear(ctx context.Context, dir, y string, d nvdDescriptor) error {
	n := "nvdcve-2.0-" + y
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
	for _, x := range []string{".json.gz", ".meta", ".index.jsonl"} {
		n := "nvdcve-2.0-" + y + x
		if e := linkCopy(filepath.Join(a, n), filepath.Join(b, n)); e != nil {
			return e
		}
	}
	return nil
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
			if total > nvdGapMaxCVEs {
				return nil, 0, 0, fmt.Errorf("%d CVEs exceeds the %d-CVE limit", total, nvdGapMaxCVEs)
			}
			pages := (total + nvdGapPageSize - 1) / nvdGapPageSize
			if pages == 0 {
				pages = 1
			}
			fmt.Fprintf(out, "Applying %d modified CVEs (%d requests, about %ds)...\n", total, pages, (pages-1)*int(spacing/time.Second))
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
	return &overlayDelta{u, r}, total, downloaded, nil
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
