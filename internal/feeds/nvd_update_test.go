package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/progress"
)

type nvdServer struct {
	mu        sync.Mutex
	feeds     map[string]nvdServerFeed
	hits      map[string]int
	srv       *httptest.Server
	records   []json.RawMessage
	queries   []string
	apiStatus int
	failAfter int
	onAPI     func(int)
}
type nvdServerFeed struct {
	body []byte
	meta string
}

func newNVDServer(t *testing.T, docs map[string]string) *nvdServer {
	t.Helper()
	s := &nvdServer{feeds: map[string]nvdServerFeed{}, hits: map[string]int{}}
	for n, d := range docs {
		s.set(n, d)
	}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits[r.URL.Path]++
		if r.URL.Path == "/api" {
			q := r.URL.Query()
			s.queries = append(s.queries, r.URL.RawQuery)
			call := len(s.queries)
			records := append([]json.RawMessage(nil), s.records...)
			status := s.apiStatus
			failAfter := s.failAfter
			hook := s.onAPI
			s.mu.Unlock()
			if hook != nil {
				hook(call)
			}
			if status != 0 && (failAfter == 0 || call > failAfter) {
				w.WriteHeader(status)
				return
			}
			start, _ := time.Parse(time.RFC3339Nano, q.Get("lastModStartDate"))
			end, _ := time.Parse(time.RFC3339Nano, q.Get("lastModEndDate"))
			filtered := []json.RawMessage{}
			for _, raw := range records {
				var v struct {
					CVE struct {
						LastModified string `json:"lastModified"`
					} `json:"cve"`
				}
				_ = json.Unmarshal(raw, &v)
				tm, err := time.Parse(time.RFC3339Nano, v.CVE.LastModified)
				if err == nil && !tm.Before(start) && !tm.After(end) {
					filtered = append(filtered, raw)
				}
			}
			index, _ := strconv.Atoi(q.Get("startIndex"))
			size, _ := strconv.Atoi(q.Get("resultsPerPage"))
			if size <= 0 || index > len(filtered) {
				http.Error(w, "bad page", 400)
				return
			}
			endIndex := min(index+size, len(filtered))
			_ = json.NewEncoder(w).Encode(map[string]any{"totalResults": len(filtered), "startIndex": index, "resultsPerPage": size, "vulnerabilities": filtered[index:endIndex]})
			return
		}
		p := strings.TrimPrefix(r.URL.Path, "/")
		base, kind := "", ""
		if strings.HasSuffix(p, ".meta") {
			base, kind = strings.TrimSuffix(p, ".meta"), "meta"
		} else if strings.HasSuffix(p, ".json.gz") {
			base, kind = strings.TrimSuffix(p, ".json.gz"), "gz"
		}
		f, ok := s.feeds[base]
		s.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		if kind == "meta" {
			_, _ = w.Write([]byte(f.meta))
		} else if kind == "gz" {
			_, _ = w.Write(f.body)
		} else {
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}
func (s *nvdServer) set(n, d string) {
	b, m := gzipFeed(d)
	s.mu.Lock()
	s.feeds[n] = nvdServerFeed{b, m + "lastModifiedDate:2002-06-01T00:00:00Z\n"}
	s.mu.Unlock()
}
func (s *nvdServer) hit(p string) int { s.mu.Lock(); defer s.mu.Unlock(); return s.hits[p] }
func (s *nvdServer) client(t *testing.T) *Client {
	ch, e := cache.New(cache.Config{Root: t.TempDir(), HTTPClient: s.srv.Client()})
	if e != nil {
		t.Fatal(e)
	}
	c := NewClient(ch)
	c.NVDFeedURL = s.srv.URL
	c.NVDBaseURL = s.srv.URL + "/api"
	c.NVDGapSleep = func(context.Context, time.Duration) error { return nil }
	return c
}
func yearDoc(_ string, cve string, score float64) string {
	return `{"vulnerabilities":[{"cve":{"id":"` + cve + `","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":` + ftoa(score) + `}}]}}}]}`
}
func ftoa(f float64) string {
	if f == 3 {
		return "3.0"
	}
	if f == 5 {
		return "5.0"
	}
	if f == 6 {
		return "6.0"
	}
	if f == 9 {
		return "9.0"
	}
	return "7.5"
}
func updateDocs() map[string]string {
	return map[string]string{"nvdcve-2.0-2002": yearDoc("2002", "CVE-2002-0001", 5), "nvdcve-2.0-modified": `{"vulnerabilities":[]}`, "nvdcve-2.0-recent": `{"vulnerabilities":[]}`}
}
func runUpdate(t *testing.T, c *Client, now time.Time) NVDUpdateSummary {
	t.Helper()
	s, e := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now})
	if e != nil {
		t.Fatal(e)
	}
	return s
}

// The feed data in this test is synthetic.
func TestNVDFullUpdateFillsGapBeforeCachedFutureYear(t *testing.T) {
	docs := updateDocs()
	for year := 2003; year <= 2025; year++ {
		if year != 2024 {
			docs["nvdcve-2.0-"+strconv.Itoa(year)] = `{"vulnerabilities":[]}`
		}
	}
	s := newNVDServer(t, docs)
	c := s.client(t)
	if _, _, err := c.FetchNVDYearForUpdate(context.Background(), "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2023, 6, 1, 0, 0, 0, 0, time.UTC)
	summary, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now, Full: true})
	if err == nil || len(summary.YearsFailed) != 1 || summary.YearsFailed[0] != "2024" {
		t.Fatalf("summary=%+v error=%v", summary, err)
	}
	if _, published := c.nvdPublishedDir(); published {
		t.Fatal("generation published despite missing metadata")
	}

	s.set("nvdcve-2.0-2024", `{"vulnerabilities":[]}`)
	summary, err = c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now, Full: true})
	if err != nil {
		t.Fatal(err)
	}
	dir, published := c.nvdPublishedDir()
	if !published {
		t.Fatal("generation was not published")
	}
	state, err := loadNVDStateAt(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Years) != 2025-nvdFirstYear+1 {
		t.Fatalf("years=%v", state.Years)
	}
	for i, year := range state.Years {
		if want := strconv.Itoa(nvdFirstYear + i); year != want {
			t.Fatalf("years[%d]=%s, want %s", i, year, want)
		}
	}
}

func TestUpdateNVDColdPublishesGeneration(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	root := c.nvdCachePath()
	b, e := os.ReadFile(filepath.Join(root, "current"))
	if e != nil {
		t.Fatal(e)
	}
	gen := strings.TrimSpace(string(b))
	for _, n := range []string{"manifest.json", "modified-overlay.jsonl", "nvdcve-2.0-2002.json.gz", "nvdcve-2.0-2002.meta", "nvdcve-2.0-2002.index.jsonl"} {
		if _, e = os.Stat(filepath.Join(root, gen, n)); e != nil {
			t.Fatalf("%s: %v", n, e)
		}
	}
	if s.hit("/nvdcve-2.0-2002.meta") != 1 {
		t.Fatal("year descriptor was fetched more than once")
	}
}

func TestNVDStagingAndOldGenerationAreNeverRead(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	root := c.nvdCachePath()
	old, _ := c.nvdPublishedDir()
	stage := filepath.Join(root, "staging-leftover")
	if e := os.Mkdir(stage, 0o755); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(stage, nvdOverlayName), []byte("bad"), 0o644); e != nil {
		t.Fatal(e)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(context.Background(), &res)
	if res.Findings[0].CVSSBaseScore == nil {
		t.Fatal("staging interfered with enrichment")
	}
	s.set("nvdcve-2.0-modified", `{"vulnerabilities":[{"cve":{"id":"CVE-2002-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.0}}]}}}]}`)
	runUpdate(t, c, now.Add(time.Hour))
	if _, e := os.Stat(stage); !os.IsNotExist(e) {
		t.Fatal("staging not collected")
	}
	if _, e := os.Stat(old); e != nil {
		t.Fatal("previous generation was collected too early")
	}
	if readPointer(root, nvdPreviousName) != filepath.Base(old) {
		t.Fatalf("previous pointer: %q, want %s", readPointer(root, nvdPreviousName), filepath.Base(old))
	}
	s.set("nvdcve-2.0-modified", `{"vulnerabilities":[{"cve":{"id":"CVE-2002-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":8.0}}]}}}]}`)
	runUpdate(t, c, now.Add(2*time.Hour))
	if _, e := os.Stat(old); !os.IsNotExist(e) {
		t.Fatal("old generation not collected after the next update")
	}
}

func TestNVDLocalBaseStatusIgnoresJunkFiles(t *testing.T) {
	s := newNVDServer(t, map[string]string{})
	c := s.client(t)
	if e := os.MkdirAll(c.nvdCachePath(), 0o755); e != nil {
		t.Fatal(e)
	}
	_ = os.WriteFile(filepath.Join(c.nvdCachePath(), "nvdcve-2.0-2025.json.gz"), []byte("junk"), 0o644)
	if exists, _ := c.NVDLocalBaseStatus(time.Now()); exists {
		t.Fatal("junk counted as base")
	}
}

func TestUpdateNVDColdFailureLeavesNoBase(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	oldBody, _ := gzipFeed(yearDoc("2002", "CVE-2002-0001", 5))
	_, newMeta := gzipFeed(yearDoc("2002", "CVE-2002-0001", 9))
	s.mu.Lock()
	s.feeds["nvdcve-2.0-2002"] = nvdServerFeed{body: oldBody, meta: newMeta}
	s.mu.Unlock()
	_, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now})
	if err == nil {
		t.Fatal("expected an error when a cold update cannot publish a database")
	}
	if _, e := os.Stat(filepath.Join(c.nvdCachePath(), "current")); !os.IsNotExist(e) {
		t.Fatal("failed cold update published current")
	}
}

func TestGCSkipsWhenLockHeld(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	nvd := c.nvdCachePath()
	cur, _ := c.nvdPublishedDir()
	stage := filepath.Join(nvd, "staging-held")
	extra := filepath.Join(nvd, "gen-extra")
	if e := os.Mkdir(stage, 0o755); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(extra, 0o755); e != nil {
		t.Fatal(e)
	}
	lk, e := OpenNVDLock(c.cache.Root())
	if e != nil {
		t.Fatal(e)
	}
	if e = LockNVDShared(lk); e != nil {
		t.Fatal(e)
	}
	c.gcNVD(true)
	if _, e = os.Stat(stage); e != nil {
		t.Fatal("GC collected staging while the shared lock was held")
	}
	if _, e = os.Stat(extra); e != nil {
		t.Fatal("GC collected an extra generation while the shared lock was held")
	}
	if e = UnlockNVD(lk); e != nil {
		t.Fatal(e)
	}
	lk.Close()
	c.gcNVD(true)
	if _, e = os.Stat(stage); !os.IsNotExist(e) {
		t.Fatal("staging not collected after unlock")
	}
	if _, e = os.Stat(extra); !os.IsNotExist(e) {
		t.Fatal("extra generation not collected after unlock")
	}
	if _, e = os.Stat(cur); e != nil {
		t.Fatal("current generation was collected")
	}
}

func TestEnrichNVDReportsLockFailure(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	lock := NVDLockPath(c.cache.Root())
	_ = os.Remove(lock)
	if e := os.Mkdir(lock, 0o755); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(lock) })
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(context.Background(), &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 5 {
		t.Fatalf("enrich should still apply scores when the lock cannot be taken: %+v", res.Findings[0])
	}
	found := false
	for _, g := range res.Coverage {
		if g.Source == "nvd" && g.Advisory && strings.Contains(g.Reason, "could not lock") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected lock-failure coverage gap, got %+v", res.Coverage)
	}
}

// The NVD documents and records in this test are synthetic.
type gapRoundTrip func(*http.Request) (*http.Response, error)

func (f gapRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNVDGapWithoutSockets(t *testing.T) {
	calls := 0
	httpClient := &http.Client{Transport: gapRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"totalResults":2,"startIndex":0,"resultsPerPage":2,"vulnerabilities":[{"cve":{"id":"CVE-2002-0001","lastModified":"2002-06-03T00:00:00.000","vulnStatus":"Rejected"}},{"cve":{"id":"CVE-2002-0001","lastModified":"2002-06-02T00:00:00.000","metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9}}]}}}]}`)), Header: make(http.Header)}, nil
	})}
	ch, err := cache.New(cache.Config{Root: t.TempDir(), HTTPClient: httpClient})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(ch)
	c.NVDBaseURL = "https://synthetic.invalid/cves"
	now := time.Date(2002, 6, 10, 0, 0, 0, 0, time.UTC)
	delta, count, _, err := c.fetchNVDGap(context.Background(), io.Discard, now.Add(-9*24*time.Hour), now)
	if err != nil || count != 2 || calls != 1 || len(delta.rej) != 1 || len(delta.ups) != 0 {
		t.Fatalf("delta=%+v count=%d calls=%d err=%v", delta, count, calls, err)
	}
}

func TestNVDGapCanceled(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	old, _ := c.nvdPublishedDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now.Add(10 * 24 * time.Hour)})
	current, _ := c.nvdPublishedDir()
	if err != context.Canceled || current != old || s.hit("/nvdcve-2.0-2002.json.gz") != 1 {
		t.Fatalf("canceled update: error %v, current %s", err, current)
	}
}

// All records and identifiers below are synthetic.
func apiRecord(id string, when time.Time, score int) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"cve":{"id":%q,"lastModified":%q,"vulnStatus":"Analyzed","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":%d}}]}}}`, id, when.UTC().Format(time.RFC3339), score))
}
func TestNVDIncrementalAPI(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	s.records = []json.RawMessage{apiRecord("CVE-2002-0001", now.Add(time.Hour), 9)}
	var out strings.Builder
	sum, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(9 * 24 * time.Hour), Out: &out})
	if err != nil || sum.CVEsApplied != 1 || s.hit("/nvdcve-2.0-2002.json.gz") != 1 {
		t.Fatalf("summary=%+v err=%v", sum, err)
	}
	ov, err := c.loadNVDOverlay()
	if err != nil || ov["CVE-2002-0001"] == nil || ov["CVE-2002-0001"].Score != 9 {
		t.Fatalf("overlay=%v err=%v", ov, err)
	}
	s.records = nil
	out.Reset()
	sum, err = c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(10 * 24 * time.Hour), Out: &out})
	if err != nil || !sum.UpToDate || !strings.Contains(out.String(), "up to date") {
		t.Fatalf("summary=%+v err=%v output=%s", sum, err, out.String())
	}
}

func TestNVDInvalidCoverageFailsClosed(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"invalid string", `"invalid"`}, {"empty string", `""`},
		{"null", `null`}, {"number", `123`}, {"corrupt JSON", ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newNVDServer(t, updateDocs())
			c := s.client(t)
			now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
			runUpdate(t, c, now)
			dir, _ := c.nvdPublishedDir()
			path := filepath.Join(dir, nvdStateName)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(data, &fields); err != nil {
				t.Fatal(err)
			}
			if tc.name == "corrupt JSON" {
				data = []byte(`{"covered_until":`)
			} else {
				fields["covered_until"] = json.RawMessage(tc.value)
				data, err = json.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(path, data, 0o644); err != nil {
				t.Fatal(err)
			}
			if exists, stale := c.NVDLocalBaseStatus(now); !exists || !stale {
				t.Fatalf("invalid manifest: exists=%v stale=%v", exists, stale)
			}
			_, err = c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(24 * time.Hour)})
			if err == nil || !strings.Contains(err.Error(), "hfai update --full") {
				t.Fatalf("unexpected error: %v", err)
			}
			current, ok := c.nvdPublishedDir()
			after, readErr := os.ReadFile(path)
			if !ok || current != dir || readErr != nil || string(after) != string(data) || s.hit("/api") != 0 || s.hit("/nvdcve-2.0-2002.json.gz") != 1 {
				t.Fatalf("generation changed or downloads occurred: current=%s read error=%v", current, readErr)
			}
		})
	}
}

func TestNVDChunksPublishAndFailure(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	first, _ := c.nvdPublishedDir()
	s.apiStatus = 503
	s.failAfter = 1
	var out strings.Builder
	_, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(365 * 24 * time.Hour), Out: &out})
	current, _ := c.nvdPublishedDir()
	state, _ := c.loadNVDState()
	if err == nil || first == current || state.CoveredUntil != now.Add(30*24*time.Hour).Format(time.RFC3339) || !strings.Contains(out.String(), "NVD API unavailable") {
		t.Fatalf("err=%v state=%+v output=%s", err, state, out.String())
	}
	if exists, stale := c.NVDLocalBaseStatus(now.Add(365 * 24 * time.Hour)); !exists || !stale {
		t.Fatalf("partial coverage: exists=%v stale=%v", exists, stale)
	}
	s.apiStatus = 0
	s.failAfter = 0
	s.queries = nil
	_, err = c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(365 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	var last time.Time
	for i, raw := range s.queries {
		q, _ := url.ParseQuery(raw)
		a, _ := time.Parse(time.RFC3339Nano, q.Get("lastModStartDate"))
		b, _ := time.Parse(time.RFC3339Nano, q.Get("lastModEndDate"))
		if b.Sub(a) >= 120*24*time.Hour || (i > 0 && !a.Equal(last)) {
			t.Fatalf("noncontiguous range %s", raw)
		}
		last = b
	}
	if len(s.queries) < 2 {
		t.Fatal("expected multiple chunks")
	}
}
func TestNVDRepairAndMigration(t *testing.T) {
	for _, mode := range []string{"corrupt", "missing", "old"} {
		t.Run(mode, func(t *testing.T) {
			s := newNVDServer(t, updateDocs())
			c := s.client(t)
			now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
			runUpdate(t, c, now)
			dir, _ := c.nvdPublishedDir()
			state, _ := c.loadNVDState()
			state.CoveredUntil = now.Add(5 * 24 * time.Hour).Format(time.RFC3339)
			if mode == "old" {
				state.CoveredUntil = ""
				state.YearFileSHA256 = nil
			}
			data, _ := json.Marshal(state)
			if err := os.WriteFile(filepath.Join(dir, nvdStateName), data, 0644); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "nvdcve-2.0-2002.json.gz")
			if mode == "missing" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "corrupt" {
				b, _ := os.ReadFile(path)
				b[len(b)/2] ^= 1
				if err := os.WriteFile(path, b, 0644); err != nil {
					t.Fatal(err)
				}
			}
			_, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(9 * 24 * time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			hits := s.hit("/nvdcve-2.0-2002.json.gz")
			want := 2
			if mode == "old" {
				want = 1
			}
			if hits != want {
				t.Fatalf("downloads=%d", hits)
			}
			q, _ := url.ParseQuery(s.queries[0])
			expected := now.Add(-time.Hour)
			if mode == "old" {
				expected = now.Add(-25 * time.Hour)
			}
			if q.Get("lastModStartDate") != expected.Format("2006-01-02T15:04:05.000Z") {
				t.Fatal(q)
			}
			state, _ = c.loadNVDState()
			if state.YearFileSHA256["2002"] == "" {
				t.Fatal("missing checksum")
			}
		})
	}
}
func TestNVDFailureAndFull(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	old, _ := c.nvdPublishedDir()
	s.apiStatus = 503
	var out strings.Builder
	_, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(time.Hour), Out: &out})
	cur, _ := c.nvdPublishedDir()
	if err == nil || cur != old || !strings.Contains(out.String(), "left unchanged") {
		t.Fatalf("err=%v output=%s", err, out.String())
	}
	_, err = c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(time.Hour), Full: true})
	if err != nil || s.hit("/nvdcve-2.0-2002.json.gz") != 2 {
		t.Fatalf("full err=%v", err)
	}
}
func TestNVDPaginationNewest(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	for i := 0; i < 30000; i++ {
		s.records = append(s.records, apiRecord(fmt.Sprintf("CVE-2002-%04d", i+2), now.Add(time.Hour), 5))
	}
	s.records = append(s.records, apiRecord("CVE-2002-0001", now.Add(2*time.Hour), 9), apiRecord("CVE-2002-0001", now.Add(time.Hour), 3))
	_, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(9 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	ov, _ := c.loadNVDOverlay()
	if len(s.queries) != 16 || ov["CVE-2002-0001"] == nil || ov["CVE-2002-0001"].Score != 9 {
		t.Fatal("pagination or newest selection failed")
	}
}

func TestNVDAPITimeoutKeepsGeneration(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	old, _ := c.nvdPublishedDir()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer api.Close()
	c.NVDBaseURL = api.URL
	c.NVDUpdateTimeout = 20 * time.Millisecond
	var out strings.Builder
	_, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(time.Hour), Out: &out})
	current, _ := c.nvdPublishedDir()
	if err == nil || current != old || !strings.Contains(out.String(), "NVD API unavailable") || s.hit("/nvdcve-2.0-2002.json.gz") != 1 {
		t.Fatalf("err=%v output=%s", err, out.String())
	}
}
func TestNVDEnrichDoesNotUseNetwork(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	s.mu.Lock()
	before := 0
	for _, n := range s.hits {
		before += n
	}
	s.mu.Unlock()
	result := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(context.Background(), &result)
	s.mu.Lock()
	after := 0
	for _, n := range s.hits {
		after += n
	}
	s.mu.Unlock()
	if before != after {
		t.Fatal("enrichment made a network request")
	}
}

// Synthetic records exercise failure without changing the published overlay.
func TestNVDRepairFailurePreservesGeneration(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	s.records = []json.RawMessage{apiRecord("CVE-2002-0001", now.Add(time.Hour), 9)}
	runUpdate(t, c, now.Add(60*24*time.Hour))
	dir, _ := c.nvdPublishedDir()
	before, err := os.ReadFile(filepath.Join(dir, nvdOverlayName))
	if err != nil {
		t.Fatal(err)
	}
	state, _ := c.loadNVDState()
	if err := os.Remove(filepath.Join(dir, "nvdcve-2.0-2002.json.gz")); err != nil {
		t.Fatal(err)
	}
	s.queries = nil
	s.apiStatus = 503
	s.failAfter = 1
	_, err = c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(100 * 24 * time.Hour)})
	current, _ := c.nvdPublishedDir()
	after, readErr := os.ReadFile(filepath.Join(current, nvdOverlayName))
	next, _ := c.loadNVDState()
	if err == nil || readErr != nil || current != dir || string(before) != string(after) || state.CoveredUntil != next.CoveredUntil {
		t.Fatalf("err=%v read=%v dir=%s current=%s state=%+v next=%+v", err, readErr, dir, current, state, next)
	}
}

func TestNVDMissingOverlayFailsClosed(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	dir, _ := c.nvdPublishedDir()
	state, err := loadNVDStateAt(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	state.ModifiedHash, state.RecentHash, state.CoveredUntil = "", "", ""
	state.YearFileSHA256 = nil
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, nvdStateName), data, 0o644); err != nil {
		t.Fatal(err)
	}
	valid := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(context.Background(), &valid)
	if valid.Findings[0].CVSSBaseScore == nil || len(valid.Coverage) != 0 {
		t.Fatalf("older generation result=%+v", valid)
	}
	if err := os.Remove(filepath.Join(dir, nvdOverlayName)); err != nil {
		t.Fatal(err)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(context.Background(), &res)
	if res.Findings[0].CVSSBaseScore != nil || len(res.Coverage) == 0 || !strings.Contains(res.Coverage[0].Reason, "overlay is missing") {
		t.Fatalf("result=%+v", res)
	}
	_, err = c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(24 * time.Hour)})
	current, _ := c.nvdPublishedDir()
	if err == nil || !strings.Contains(err.Error(), "--full") || current != dir {
		t.Fatalf("err=%v current=%s", err, current)
	}
}

// All records and dates in this test are synthetic.
func TestNVDStateValidationFailsClosed(t *testing.T) {
	for _, generation := range []bool{false, true} {
		schema := 1
		if generation {
			schema = nvdStateSchema
		}
		base := fmt.Sprintf(`"schema_version":%d,"last_update":"2002-06-01T00:00:00Z","years":["2002"]`, schema)
		hash := strings.Repeat("a", 64)
		base += `,"year_hashes":{"2002":"` + hash + `"}`
		cases := map[string]string{
			"object": `{}`, "null": `null`, "array": `[]`,
			"empty years":         `{` + strings.Replace(base, `"years":["2002"]`, `"years":[]`, 1) + `}`,
			"missing last update": `{` + strings.Replace(base, `,"last_update":"2002-06-01T00:00:00Z"`, "", 1) + `}`,
			"bad last update":     `{` + strings.Replace(base, `2002-06-01T00:00:00Z`, `bad`, 1) + `}`,
			"wrong schema":        `{` + strings.Replace(base, fmt.Sprintf(`"schema_version":%d`, schema), `"schema_version":99`, 1) + `}`,
			"bad year":            `{` + strings.Replace(base, `"years":["2002"]`, `"years":["abcd"]`, 1) + `}`,
			"duplicate year":      `{` + strings.Replace(base, `"years":["2002"]`, `"years":["2002","2002"]`, 1) + `}`,
			"wrong type":          `{` + strings.Replace(base, `"years":["2002"]`, `"years":42`, 1) + `}`,
			"bad file hash":       `{` + base + `,"year_file_sha256":{"2002":"bad"}}`,
			"short year hash":     `{` + strings.Replace(base, hash, "bad", 1) + `}`,
			"non-hex year hash":   `{` + strings.Replace(base, hash, strings.Repeat("z", 64), 1) + `}`,
		}
		if generation {
			cases["missing hash"] = `{` + strings.Replace(base, `,"year_hashes":{"2002":"`+hash+`"}`, `,"year_hashes":{}`, 1) + `}`
		}
		cases["extra hash"] = `{` + strings.Replace(base, `"2002":"`+hash+`"`, `"2002":"`+hash+`","2003":"`+hash+`"`, 1) + `}`
		cases["extra file hash"] = `{` + base + `,"year_file_sha256":{"2003":"` + strings.Repeat("a", 64) + `"}}`
		for name, data := range cases {
			t.Run(fmt.Sprintf("generation=%t/%s", generation, name), func(t *testing.T) {
				s := newNVDServer(t, updateDocs())
				c := s.client(t)
				now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
				runUpdate(t, c, now)
				dir, _ := c.nvdPublishedDir()
				statePath := filepath.Join(dir, nvdStateName)
				if !generation {
					// Populate the legacy cache through its normal writer, including
					// the checksum metadata required by LoadCached.
					if _, _, err := c.FetchNVDYearForUpdate(context.Background(), "2002", nil); err != nil {
						t.Fatal(err)
					}
					if err := os.Remove(filepath.Join(c.nvdCachePath(), nvdCurrentName)); err != nil {
						t.Fatal(err)
					}
					statePath = filepath.Join(c.nvdCachePath(), "update-state.json")
				}
				if err := os.WriteFile(statePath, []byte(data), 0o644); err != nil {
					t.Fatal(err)
				}
				s.mu.Lock()
				s.hits = map[string]int{}
				s.queries = nil
				s.mu.Unlock()
				_, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now})
				if err == nil || !strings.Contains(err.Error(), "hfai update --full") {
					t.Fatalf("update error: %v", err)
				}
				if current, gen := c.nvdPublishedDir(); gen != generation || (generation && current != dir) {
					t.Fatalf("generation changed: %s", current)
				}
				s.mu.Lock()
				hits := len(s.hits)
				s.mu.Unlock()
				if hits != 0 {
					t.Fatalf("update made network requests: %d", hits)
				}
				res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.Unknown}}}
				c.EnrichNVD(context.Background(), &res)
				if res.Findings[0].CVSSBaseScore != nil || len(res.Coverage) != 1 || !res.Coverage[0].Advisory || !strings.Contains(res.Coverage[0].Reason, "hfai update --full") {
					t.Fatalf("result=%+v", res)
				}
				if exists, stale := c.NVDLocalBaseStatus(now); !exists || !stale {
					t.Fatalf("exists=%v stale=%v", exists, stale)
				}
			})
		}
	}
}

func TestNVDLegacyStateAllowsAbsentYearHash(t *testing.T) {
	state := &NVDUpdateState{SchemaVersion: 1, LastUpdate: "2002-06-01T00:00:00Z", Years: []string{"2002"}}
	if err := validateNVDState(state, false); err != nil {
		t.Fatal(err)
	}
}

// The feed data and CVE records in this test are synthetic.
func TestNVDGenerationDescriptorFailsClosed(t *testing.T) {
	for _, problem := range []string{"mismatch", "missing", "invalid"} {
		t.Run(problem, func(t *testing.T) {
			s := newNVDServer(t, updateDocs())
			c := s.client(t)
			now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
			runUpdate(t, c, now)
			dir, _ := c.nvdPublishedDir()
			metaPath := filepath.Join(dir, "nvdcve-2.0-2002.meta")
			switch problem {
			case "mismatch":
				state, err := loadNVDStateAt(dir, true)
				if err != nil {
					t.Fatal(err)
				}
				wrongHash := strings.Repeat("0", 64)
				if strings.EqualFold(state.YearHashes["2002"], wrongHash) {
					wrongHash = strings.Repeat("1", 64)
				}
				state.YearHashes["2002"] = wrongHash
				data, err := json.Marshal(state)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, nvdStateName), data, 0o644); err != nil {
					t.Fatal(err)
				}
			case "missing":
				if err := os.Remove(metaPath); err != nil {
					t.Fatal(err)
				}
			case "invalid":
				if err := os.WriteFile(metaPath, []byte("invalid"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			s.mu.Lock()
			s.hits = map[string]int{}
			s.queries = nil
			s.mu.Unlock()
			_, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now})
			if err == nil || !strings.Contains(err.Error(), "hfai update --full") {
				t.Fatalf("update error: %v", err)
			}
			res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.Unknown}}}
			c.EnrichNVD(context.Background(), &res)
			if res.Findings[0].CVSSBaseScore != nil || len(res.Coverage) != 1 || !strings.Contains(res.Coverage[0].Reason, "hfai update --full") {
				t.Fatalf("result=%+v", res)
			}
			s.mu.Lock()
			hits, queries := len(s.hits), len(s.queries)
			s.mu.Unlock()
			if hits != 0 || queries != 0 {
				t.Fatalf("network requests: hits=%d queries=%d", hits, queries)
			}
		})
	}
}

// The feed data and CVE records in these tests are synthetic.
func TestNVDInvalidManifestScan(t *testing.T) {
	for _, missingOverlay := range []bool{false, true} {
		for _, data := range []string{`{"covered_until":null}`, `{"covered_until":""}`, `{"covered_until":123}`, `{"covered_until":"invalid"}`, `{"covered_until":`} {
			t.Run(fmt.Sprintf("overlay_missing=%t/state=%s", missingOverlay, data), func(t *testing.T) {
				s := newNVDServer(t, updateDocs())
				c := s.client(t)
				now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
				runUpdate(t, c, now)
				dir, _ := c.nvdPublishedDir()
				if err := os.WriteFile(filepath.Join(dir, nvdStateName), []byte(data), 0o644); err != nil {
					t.Fatal(err)
				}
				if missingOverlay {
					if err := os.Remove(filepath.Join(dir, nvdOverlayName)); err != nil {
						t.Fatal(err)
					}
				}
				s.mu.Lock()
				before := len(s.hits)
				for _, count := range s.hits {
					before += count
				}
				s.mu.Unlock()
				res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.Unknown}}}
				c.EnrichNVD(context.Background(), &res)
				if res.Findings[0].CVSSBaseScore != nil || res.Findings[0].Exposure != correlate.Unknown || len(res.Coverage) != 1 || !res.Coverage[0].Advisory || !strings.Contains(res.Coverage[0].Reason, "manifest unreadable") || !strings.Contains(res.Coverage[0].Reason, "hfai update --full") {
					t.Fatalf("result=%+v", res)
				}
				if exists, stale := c.NVDLocalBaseStatus(now); !exists || !stale {
					t.Fatalf("exists=%v stale=%v", exists, stale)
				}
				s.mu.Lock()
				after := len(s.hits)
				for _, count := range s.hits {
					after += count
				}
				s.mu.Unlock()
				if before != after {
					t.Fatal("scan accessed network")
				}
			})
		}
	}
}

func TestNVDLegacyStateMigration(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		t.Run(fmt.Sprintf("invalid=%t", invalid), func(t *testing.T) {
			s := newNVDServer(t, updateDocs())
			c := s.client(t)
			now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
			if err := os.MkdirAll(c.nvdCachePath(), 0o755); err != nil {
				t.Fatal(err)
			}
			feed := s.feeds["nvdcve-2.0-2002"]
			for name, data := range map[string][]byte{"nvdcve-2.0-2002.json.gz": feed.body, "nvdcve-2.0-2002.meta": []byte(feed.meta)} {
				if err := os.WriteFile(filepath.Join(c.nvdCachePath(), name), data, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if invalid {
				if err := os.WriteFile(filepath.Join(c.nvdCachePath(), "update-state.json"), []byte(`{"covered_until":null}`), 0o644); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(filepath.Join(c.nvdCachePath(), "update-state.json"), []byte(`{"schema_version":1,"last_update":"2002-06-01T00:00:00Z","years":["2002"]}`), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			_, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now})
			if invalid {
				if err == nil || !strings.Contains(err.Error(), "hfai update --full") || s.hit("/nvdcve-2.0-2002.json.gz") != 0 {
					t.Fatalf("err=%v downloads=%d", err, s.hit("/nvdcve-2.0-2002.json.gz"))
				}
				_, err = c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now, Full: true})
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, generation := c.nvdPublishedDir(); !generation {
				t.Fatal("generation not published")
			}
		})
	}
}

func TestNVDFullCoverageUsesEarliestDescriptor(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 10, 0, 0, 0, 0, time.UTC)
	yearTime := now.Add(-5 * 24 * time.Hour)
	s.mu.Lock()
	for name, feed := range s.feeds {
		timestamp := now.Add(-24 * time.Hour)
		if name == "nvdcve-2.0-2002" {
			timestamp = yearTime
		}
		feed.meta = strings.Replace(feed.meta, "2002-06-01T00:00:00Z", timestamp.Format(time.RFC3339), 1)
		s.feeds[name] = feed
	}
	s.mu.Unlock()
	_, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now, Full: true})
	if err != nil {
		t.Fatal(err)
	}
	state, err := c.loadNVDState()
	if err != nil || state.CoveredUntil != yearTime.Format(time.RFC3339) {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	s.records = []json.RawMessage{apiRecord("CVE-2002-0001", yearTime.Add(time.Hour), 9)}
	runUpdate(t, c, now.Add(time.Hour))
	q, err := url.ParseQuery(s.queries[0])
	if err != nil || q.Get("lastModStartDate") != yearTime.Add(-time.Hour).Format("2006-01-02T15:04:05.000Z") {
		t.Fatalf("query=%v err=%v", q, err)
	}
	overlay, err := c.loadNVDOverlay()
	if err != nil || overlay["CVE-2002-0001"] == nil || overlay["CVE-2002-0001"].Score != 9 {
		t.Fatalf("overlay=%v err=%v", overlay, err)
	}
}

// The feed data and CVE records in this test are synthetic.
func TestNVDDamagedGenerationFailsClosed(t *testing.T) {
	for _, damage := range []string{"unlisted blob", "no usable blobs", "missing overlay", "damaged manifest"} {
		t.Run(damage, func(t *testing.T) {
			s := newNVDServer(t, updateDocs())
			c := s.client(t)
			now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
			runUpdate(t, c, now)
			dir, _ := c.nvdPublishedDir()
			switch damage {
			case "unlisted blob":
				if err := os.WriteFile(filepath.Join(dir, "nvdcve-2.0-2003.json.gz"), []byte("invalid"), 0o644); err != nil {
					t.Fatal(err)
				}
			case "no usable blobs", "missing overlay", "damaged manifest":
				if err := os.Remove(filepath.Join(dir, "nvdcve-2.0-2002.json.gz")); err != nil {
					t.Fatal(err)
				}
				if damage == "missing overlay" {
					if err := os.Remove(filepath.Join(dir, nvdOverlayName)); err != nil {
						t.Fatal(err)
					}
				}
				if damage == "damaged manifest" {
					if err := os.WriteFile(filepath.Join(dir, nvdStateName), []byte("invalid"), 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
			if exists, stale := c.NVDLocalBaseStatus(now); !exists || !stale {
				t.Fatalf("exists=%v stale=%v", exists, stale)
			}
			res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.Unknown}}}
			c.EnrichNVD(context.Background(), &res)
			if res.Findings[0].CVSSBaseScore != nil || len(res.Coverage) != 1 || !res.Coverage[0].Advisory || !strings.Contains(res.Coverage[0].Reason, "hfai update --full") {
				t.Fatalf("result=%+v", res)
			}
			if damage == "no usable blobs" && !strings.Contains(res.Coverage[0].Reason, "local generation has no usable yearly feeds") {
				t.Fatalf("result=%+v", res)
			}
			if damage == "unlisted blob" {
				if _, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now}); err == nil || !strings.Contains(err.Error(), "hfai update --full") {
					t.Fatalf("update error: %v", err)
				}
			}
		})
	}
}

func TestUpdateLockPreventsGCAndRequests(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	stage := filepath.Join(c.nvdCachePath(), "staging-active")
	if err := os.MkdirAll(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	lock, err := AcquireNVDUpdateLock(c.cache.Root())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)})
	if !errors.Is(err, ErrNVDUpdateInProgress) {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(stage); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	hits := len(s.hits)
	s.mu.Unlock()
	if hits != 0 {
		t.Fatalf("made %d requests", hits)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	runUpdate(t, c, time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC))
	lock, err = AcquireNVDUpdateLock(c.cache.Root())
	if err != nil {
		t.Fatalf("lock after success: %v", err)
	}
	// A scan can read the published generation while the update lock is held.
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(context.Background(), &res)
	if res.Findings[0].CVSSBaseScore == nil {
		t.Fatal("scan did not enrich while update lock held")
	}
	lock.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = c.UpdateNVD(ctx, NVDUpdateOptions{Full: true, Now: time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)})
	if err == nil {
		t.Fatal("expected cancelled update to fail")
	}
	lock, err = AcquireNVDUpdateLock(c.cache.Root())
	if err != nil {
		t.Fatalf("lock after failure: %v", err)
	}
	lock.Close()
	runUpdate(t, c, time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC))
}

// All CVEs and feed records in these regression tests are synthetic.
func TestNVDEarlyCVEsFullAndIncremental(t *testing.T) {
	docs := updateDocs()
	docs["nvdcve-2.0-2002"] = `{"vulnerabilities":[{"cve":{"id":"CVE-1999-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":5.0}}]}}},{"cve":{"id":"CVE-2000-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":5.0}}]}}},{"cve":{"id":"CVE-2001-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":5.0}}]}}}]}`
	s := newNVDServer(t, docs)
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	if _, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now, Full: true}); err != nil {
		t.Fatal(err)
	}
	scan := func(want float64) {
		t.Helper()
		res := correlate.Result{}
		for _, id := range []string{"CVE-1999-0001", "CVE-2000-0001", "CVE-2001-0001"} {
			res.Findings = append(res.Findings, correlate.Finding{CVE: id, Exposure: correlate.VulnerableNoFix})
		}
		c.EnrichNVD(context.Background(), &res)
		if len(res.Coverage) != 0 {
			t.Fatalf("coverage: %+v", res.Coverage)
		}
		for i, f := range res.Findings {
			expected := 5.0
			if i == 2 {
				expected = want
			}
			if f.CVSSBaseScore == nil || *f.CVSSBaseScore != expected {
				t.Fatalf("finding: %+v", f)
			}
		}
	}
	scan(5)
	s.records = []json.RawMessage{apiRecord("CVE-2001-0001", now.Add(time.Hour), 9)}
	sum := runUpdate(t, c, now.Add(9*24*time.Hour))
	if !sum.GapUpdate || sum.CVEsApplied != 1 {
		t.Fatalf("summary: %+v", sum)
	}
	scan(9)
	dir, _ := c.nvdPublishedDir()
	if err := os.WriteFile(filepath.Join(dir, "nvdcve-2.0-2002.json.gz"), []byte("damaged"), 0644); err != nil {
		t.Fatal(err)
	}
	s.records = nil
	runUpdate(t, c, now.Add(10*24*time.Hour))
	overlay, err := c.loadNVDOverlay()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := overlay["CVE-2001-0001"]; ok {
		t.Fatalf("stale overlay: %v", overlay)
	}
	scan(5)
	if s.hit("/nvdcve-2.0-2002.json.gz") != 2 {
		t.Fatal("2002 feed was not repaired")
	}
	for _, year := range []string{"1999", "2000", "2001"} {
		for _, ext := range []string{".meta", ".json.gz"} {
			if s.hit("/nvdcve-2.0-"+year+ext) != 0 {
				t.Fatalf("requested %s%s", year, ext)
			}
		}
	}
}

func TestNVDManifestMissingYearFailsClosed(t *testing.T) {
	docs := updateDocs()
	docs["nvdcve-2.0-2003"] = yearDoc("2003", "CVE-2003-0001", 5)
	docs["nvdcve-2.0-2004"] = yearDoc("2004", "CVE-2004-0001", 5)
	s := newNVDServer(t, docs)
	c := s.client(t)
	now := time.Date(2004, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	dir, _ := c.nvdPublishedDir()
	state, err := c.loadNVDState()
	if err != nil {
		t.Fatal(err)
	}
	state.LastUpdate = "2005-01-01T00:00:00Z"
	if err := validateNVDState(state, true); err != nil {
		t.Fatalf("manifest ending before last_update year: %v", err)
	}
	state.Years = []string{"2002", "2004"}
	delete(state.YearHashes, "2003")
	delete(state.YearFileSHA256, "2003")
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, nvdStateName), data, 0644); err != nil {
		t.Fatal(err)
	}
	_, err = c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(time.Hour)})
	if err == nil || !strings.Contains(err.Error(), "manifest lists no feed for 2003") || !strings.Contains(err.Error(), "hfai update --full") {
		t.Fatalf("update error: %v", err)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(context.Background(), &res)
	if res.Findings[0].CVSSBaseScore != nil || len(res.Coverage) != 1 || !strings.Contains(res.Coverage[0].Reason, "manifest unreadable") || !strings.Contains(res.Coverage[0].Reason, "manifest lists no feed for 2003") || !strings.Contains(res.Coverage[0].Reason, "hfai update --full") {
		t.Fatalf("result: %+v", res)
	}
}

// The feed documents and CVE identifiers in this test are synthetic.
func TestNVDDeltaAddsInterveningYears(t *testing.T) {
	docs := updateDocs()
	for year := 2003; year <= 2023; year++ {
		y := strconv.Itoa(year)
		docs["nvdcve-2.0-"+y] = yearDoc(y, "CVE-"+y+"-0001", 5)
	}
	s := newNVDServer(t, docs)
	c := s.client(t)
	now := time.Date(2023, 12, 31, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	s.set("nvdcve-2.0-2025", yearDoc("2025", "CVE-2025-0001", 5))
	s.records = []json.RawMessage{apiRecord("CVE-2025-0001", now.Add(time.Hour), 9)}
	sum, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(24 * time.Hour)})
	if err == nil || !strings.Contains(err.Error(), "yearly metadata unavailable: [2024]") {
		t.Fatalf("missing descriptor: summary=%+v err=%v", sum, err)
	}
	// Earlier API chunks may publish; the failing chunk must not add 2025 without 2024.
	if st, e := c.loadNVDState(); e != nil || len(st.Years) != 22 || st.Years[21] != "2023" {
		t.Fatalf("state after failed update: %+v err=%v", st, e)
	}
	s.set("nvdcve-2.0-2024", yearDoc("2024", "CVE-2024-0001", 5))
	runUpdate(t, c, now.Add(24*time.Hour))
	state, err := c.loadNVDState()
	if err != nil || len(state.Years) != 24 || state.Years[22] != "2024" || state.Years[23] != "2025" {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	s.records = nil
	runUpdate(t, c, now.Add(48*time.Hour))
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2024-0001", Exposure: correlate.VulnerableNoFix}, {CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(context.Background(), &res)
	if len(res.Coverage) != 0 || res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 5 || res.Findings[1].CVSSBaseScore == nil || *res.Findings[1].CVSSBaseScore != 9 {
		t.Fatalf("scan result: %+v", res)
	}
}

func TestNVDMissingYearFileScanAndRepair(t *testing.T) {
	docs := updateDocs()
	docs["nvdcve-2.0-2003"] = yearDoc("2003", "CVE-2003-0001", 5)
	s := newNVDServer(t, docs)
	c := s.client(t)
	now := time.Date(2003, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	dir, _ := c.nvdPublishedDir()
	if err := os.Remove(filepath.Join(dir, "nvdcve-2.0-2002.json.gz")); err != nil {
		t.Fatal(err)
	}
	scan := func() correlate.Result {
		res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.VulnerableNoFix}}}
		c.EnrichNVD(context.Background(), &res)
		return res
	}
	res := scan()
	if res.Findings[0].CVSSBaseScore != nil || len(res.Coverage) != 1 || !strings.Contains(res.Coverage[0].Reason, "missing or has a damaged feed for 2002 (1 findings)") || !strings.Contains(res.Coverage[0].Reason, "hfai update") || strings.Contains(res.Coverage[0].Reason, dir) {
		t.Fatalf("result: %+v", res)
	}
	if err := os.WriteFile(filepath.Join(dir, "nvdcve-2.0-2002.json.gz"), []byte("damaged"), 0644); err != nil {
		t.Fatal(err)
	}
	res = scan()
	if len(res.Coverage) != 1 || !strings.Contains(res.Coverage[0].Reason, "(1 findings): ") || !strings.Contains(res.Coverage[0].Reason, "; run 'hfai update'") {
		t.Fatalf("damaged feed result: %+v", res)
	}
	runUpdate(t, c, now.Add(time.Hour))
	res = scan()
	if s.hit("/nvdcve-2.0-2002.json.gz") != 2 || res.Findings[0].CVSSBaseScore == nil || len(res.Coverage) != 0 {
		t.Fatalf("repair result: %+v", res)
	}
}

type recordedProgress struct {
	labels           []string
	updates          [][2]int64
	finishes, aborts int
	etas             []time.Duration
}

func (p *recordedProgress) Start(label, unit string, total int64) { p.labels = append(p.labels, label) }
func (p *recordedProgress) Update(done, total int64) {
	p.updates = append(p.updates, [2]int64{done, total})
}
func (p *recordedProgress) Clear()                 {}
func (p *recordedProgress) Finish()                { p.finishes++ }
func (p *recordedProgress) Abort()                 { p.aborts++ }
func (p *recordedProgress) SetETA(d time.Duration) { p.etas = append(p.etas, d) }

func TestNVDProgressMultipleChunks(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	// These records and identifiers are synthetic.
	for i := 0; i < nvdGapPageSize+1; i++ {
		s.records = append(s.records, apiRecord(fmt.Sprintf("CVE-2002-%04d", i+2), now.Add(time.Hour), 5))
	}
	p := &recordedProgress{}
	_, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(65 * 24 * time.Hour), Progress: p})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(p.labels) != "[NVD API chunk 1/3, page NVD API chunk 2/3, page NVD API chunk 3/3, page]" || fmt.Sprint(p.updates) != "[[1 2] [2 2] [1 1] [1 1]]" || p.finishes != 3 {
		t.Fatalf("progress=%+v", p)
	}
	if len(p.etas) != 4 || p.etas[0] != 5*nvdGapSpacing || p.etas[3] != 0 {
		t.Fatalf("ETA=%v", p.etas)
	}
}

func TestNVDProgressSharedWriter(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	var out strings.Builder
	_, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(time.Hour), Out: &out, Progress: progress.New(&out, true)})
	if err != nil {
		t.Fatal(err)
	}
	text := out.String()
	i := strings.Index(text, "Applying 0 modified CVEs")
	if i < 1 || text[i-1] != '\r' {
		t.Fatalf("text was not preceded by a cleared line: %q", text)
	}
	end := strings.IndexByte(text[i:], '\n') + i
	if end < i || end+1 >= len(text) || text[end+1] != '\r' || !strings.Contains(text[end+1:], "chunk 1/1") {
		t.Fatalf("progress was not redrawn: %q", text)
	}
}

func TestNVDProgressClearedOnFailureAndCancel(t *testing.T) {
	for _, cancelRequest := range []bool{false, true} {
		t.Run(fmt.Sprint(cancelRequest), func(t *testing.T) {
			s := newNVDServer(t, updateDocs())
			c := s.client(t)
			now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
			runUpdate(t, c, now)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if cancelRequest {
				s.onAPI = func(int) { cancel() }
			} else {
				s.apiStatus = http.StatusServiceUnavailable
			}
			var live strings.Builder
			_, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now.Add(time.Hour), Progress: progress.New(&live, true)})
			if err == nil || !strings.HasSuffix(live.String(), "\r") {
				t.Fatalf("err=%v progress=%q", err, live.String())
			}
		})
	}
}

type interruptedBody struct {
	io.ReadCloser
	read bool
}

func (b *interruptedBody) Read(p []byte) (int, error) {
	if b.read {
		return 0, io.ErrUnexpectedEOF
	}
	b.read = true
	if len(p) > 16 {
		p = p[:16]
	}
	return b.ReadCloser.Read(p)
}

type retryTransport struct {
	base        http.RoundTripper
	interrupted bool
	path        string
}

func (t *retryTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(r)
	if err == nil && strings.HasSuffix(r.URL.Path, "2002.json.gz") && !t.interrupted {
		t.interrupted = true
		t.path = r.URL.Path
		resp.Body = &interruptedBody{ReadCloser: resp.Body}
	}
	return resp, err
}
func TestNVDProgressDownloadRetry(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	transport := &retryTransport{base: http.DefaultTransport}
	ch, err := cache.New(cache.Config{Root: t.TempDir(), HTTPClient: &http.Client{Transport: transport}, Sleep: func(time.Duration) {}})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(ch)
	c.NVDFeedURL = s.srv.URL
	p := &recordedProgress{}
	_, err = c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC), Progress: p})
	if err != nil || !transport.interrupted || s.hit(transport.path) != 2 {
		t.Fatalf("err=%v path=%s hits=%d", err, transport.path, s.hit(transport.path))
	}
	var last int64
	for _, u := range p.updates {
		if u[0] < last || u[0] > u[1] {
			t.Fatalf("updates=%v", p.updates)
		}
		last = u[0]
	}
	if len(p.updates) < 3 || p.updates[len(p.updates)-1][0] != p.updates[len(p.updates)-1][1] {
		t.Fatalf("updates=%v", p.updates)
	}
}

// The feed and records are synthetic.
func TestNVDProgressAndSuccessfulOutput(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	p := &recordedProgress{}
	var out strings.Builder
	_, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now, Out: &out, Progress: p})
	if err != nil {
		t.Fatal(err)
	}
	if out.Len() == 0 || len(p.updates) == 0 || p.finishes == 0 {
		t.Fatalf("output=%q progress=%+v", out.String(), p)
	}
	last := int64(0)
	for _, u := range p.updates {
		if u[0] < last || u[0] > u[1] {
			t.Fatalf("updates=%v", p.updates)
		}
		last = u[0]
	}
	if u := p.updates[len(p.updates)-1]; u[0] != u[1] {
		t.Fatalf("last=%v", u)
	}
	p = &recordedProgress{}
	out.Reset()
	_, err = c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(time.Hour), Out: &out, Progress: p})
	if err != nil || !strings.Contains(out.String(), "up to date") {
		t.Fatalf("err=%v output=%q", err, out.String())
	}
	if len(p.labels) != 1 || !strings.Contains(p.labels[0], "chunk 1/1") || len(p.updates) != 1 || p.updates[0] != [2]int64{1, 1} {
		t.Fatalf("progress=%+v", p)
	}
}
