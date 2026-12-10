package feeds

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
)

type nvdServer struct {
	mu    sync.Mutex
	feeds map[string]nvdServerFeed
	hits  map[string]int
	srv   *httptest.Server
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
	s.feeds[n] = nvdServerFeed{b, m}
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

func TestUpdateNVDIncrementalAddsNewYear(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	s.set("nvdcve-2.0-2003", yearDoc("2003", "CVE-2003-0001", 6))
	metaBefore := s.hit("/nvdcve-2.0-2003.meta")
	s.set("nvdcve-2.0-modified", `{"vulnerabilities":[{"cve":{"id":"CVE-2003-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.0}}]}}}]}`)
	sum := runUpdate(t, c, now.Add(time.Hour))
	if len(sum.YearsUpdated) != 1 || sum.YearsUpdated[0] != "2003" {
		t.Fatalf("new year not published: %+v", sum)
	}
	if s.hit("/nvdcve-2.0-2003.meta") != metaBefore+1 {
		t.Fatal("new-year descriptor was fetched more than once during update")
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2003-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(context.Background(), &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 9 {
		t.Fatal("modified overlay did not win")
	}
}

func TestUpdateNVDIncrementalReuseAndNoop(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	old, _ := c.nvdPublishedDir()
	oldInfo, _ := os.Stat(filepath.Join(old, "nvdcve-2.0-2002.json.gz"))
	s.set("nvdcve-2.0-modified", `{"vulnerabilities":[{"cve":{"id":"CVE-2002-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.0}}]}}}]}`)
	runUpdate(t, c, now.Add(time.Hour))
	cur, _ := c.nvdPublishedDir()
	newInfo, _ := os.Stat(filepath.Join(cur, "nvdcve-2.0-2002.json.gz"))
	if !os.SameFile(oldInfo, newInfo) {
		t.Fatal("unchanged year was not hardlinked")
	}
	before := s.hit("/nvdcve-2.0-modified.json.gz")
	sum := runUpdate(t, c, now.Add(2*time.Hour))
	if !sum.UpToDate || s.hit("/nvdcve-2.0-modified.json.gz") != before {
		t.Fatal("second update was not a no-op")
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

func TestUpdateFailureKeepsCurrent(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	before, _ := os.ReadFile(filepath.Join(c.nvdCachePath(), "current"))
	s.mu.Lock()
	delete(s.feeds, "nvdcve-2.0-modified")
	s.mu.Unlock()
	runUpdate(t, c, now.Add(time.Hour))
	after, _ := os.ReadFile(filepath.Join(c.nvdCachePath(), "current"))
	if string(before) != string(after) {
		t.Fatal("failed update changed current")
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

func TestUpdateNVDWithdrawnScoreRemoved(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	s.set("nvdcve-2.0-modified", `{"vulnerabilities":[{"cve":{"id":"CVE-2002-0001","vulnStatus":"Analyzed","metrics":{}}}]}`)
	runUpdate(t, c, now.Add(time.Hour))
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(context.Background(), &res)
	if res.Findings[0].CVSSBaseScore != nil {
		t.Fatalf("withdrawn score still applied: %+v", res.Findings[0])
	}
}

func TestUpdateNVDModifiedWinsOverRecent(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	s.set("nvdcve-2.0-modified", `{"vulnerabilities":[{"cve":{"id":"CVE-2002-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.0}}]}}}]}`)
	s.set("nvdcve-2.0-recent", `{"vulnerabilities":[{"cve":{"id":"CVE-2002-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":1.0}}]}}}]}`)
	runUpdate(t, c, now.Add(time.Hour))
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(context.Background(), &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 9 {
		t.Fatalf("modified should beat recent: %+v", res.Findings[0])
	}
}

func TestUpdateNVDLeftoverGenerationIgnoredUntilGC(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	first, _ := c.nvdPublishedDir()
	s.set("nvdcve-2.0-modified", `{"vulnerabilities":[{"cve":{"id":"CVE-2002-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.0}}]}}}]}`)
	runUpdate(t, c, now.Add(time.Hour))
	cur, _ := c.nvdPublishedDir()
	// first is retained as previous; add a leftover generation that is neither.
	decoy := filepath.Join(c.nvdCachePath(), "gen-leftover")
	if e := os.MkdirAll(decoy, 0o755); e != nil {
		t.Fatal(e)
	}
	_ = os.WriteFile(filepath.Join(decoy, nvdOverlayName), []byte("not-an-overlay\n"), 0o644)
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(context.Background(), &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 9 {
		t.Fatalf("enrich must use current, not a leftover generation: %+v", res.Findings[0])
	}
	if first == cur {
		t.Fatal("expected a new current generation")
	}
	if _, e := os.Stat(first); e != nil {
		t.Fatal("previous generation should still be kept")
	}
	runUpdate(t, c, now.Add(2*time.Hour))
	if _, e := os.Stat(decoy); !os.IsNotExist(e) {
		t.Fatal("leftover generation was not collected")
	}
	if _, e := os.Stat(first); e != nil {
		t.Fatal("previous generation was collected")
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

func TestEnrichNVDUsesPinnedGeneration(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	pinned, _ := c.nvdPublishedDir()
	s.set("nvdcve-2.0-modified", `{"vulnerabilities":[{"cve":{"id":"CVE-2002-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.0}}]}}}]}`)
	runUpdate(t, c, now.Add(time.Hour))
	cur, _ := c.nvdPublishedDir()
	if cur == pinned {
		t.Fatal("update did not publish a new generation")
	}
	years := map[string]map[string]bool{"2002": {"CVE-2002-0001": true}}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.VulnerableNoFix}}}
	c.enrichNVDAt(pinned, true, years, &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 5 {
		t.Fatalf("pinned generation mixed with the new overlay: %+v", res.Findings[0])
	}
	curRes := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(context.Background(), &curRes)
	if curRes.Findings[0].CVSSBaseScore == nil || *curRes.Findings[0].CVSSBaseScore != 9 {
		t.Fatalf("current generation should apply the new overlay: %+v", curRes.Findings[0])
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
func TestUpdatePre2002CVEUsesFirstFeed(t *testing.T) {
	docs := updateDocs()
	docs["nvdcve-2.0-2002"] = `{"vulnerabilities":[{"cve":{"id":"CVE-1999-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":7.5}}]}}},{"cve":{"id":"CVE-2000-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":7.5}}]}}},{"cve":{"id":"CVE-2001-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":7.5}}]}}}]}`
	s := newNVDServer(t, docs)
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-1999-0001"}, {CVE: "CVE-2000-0001"}, {CVE: "CVE-2001-0001"}}}
	c.EnrichNVD(context.Background(), &res)
	for _, f := range res.Findings {
		if f.CVSSBaseScore == nil || *f.CVSSBaseScore != 7.5 {
			t.Fatalf("missing score: %+v", f)
		}
	}
	if len(res.Coverage) != 0 || strings.Contains(fmt.Sprint(res), "2001.json.gz") {
		t.Fatalf("coverage: %+v", res.Coverage)
	}
	s.set("nvdcve-2.0-modified", yearDoc("2002", "CVE-2001-0001", 9))
	sum := runUpdate(t, c, now.Add(time.Hour))
	checkScore := func(want float64) {
		t.Helper()
		r := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2001-0001"}}}
		c.EnrichNVD(context.Background(), &r)
		if r.Findings[0].CVSSBaseScore == nil || *r.Findings[0].CVSSBaseScore != want {
			t.Fatalf("score: %+v, want %v", r.Findings[0], want)
		}
	}
	checkScore(9)
	// A new modified feed with an unchanged base preserves the old overlay.
	s.set("nvdcve-2.0-modified", yearDoc("2002", "CVE-2000-0001", 8))
	runUpdate(t, c, now.Add(2*time.Hour))
	checkScore(9)
	// A changed 2002 base replaces pre-2002 overlay entries. Step past the
	// API gap-fill limit so the update refreshes the yearly base.
	s.set("nvdcve-2.0-2002", yearDoc("2002", "CVE-2001-0001", 6))
	s.set("nvdcve-2.0-modified", yearDoc("2002", "CVE-2000-0001", 7))
	runUpdate(t, c, now.Add(100*24*time.Hour))
	checkScore(6)
	if strings.Contains(fmt.Sprint(sum), "2001") || s.hit("/nvdcve-2.0-2001.meta") != 0 || s.hit("/nvdcve-2.0-2001.json.gz") != 0 {
		t.Fatalf("unexpected year: %+v", sum)
	}
}

// The API records and CVE identifiers in these tests are synthetic.
func TestNVDGapUpdate(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	before, _ := c.loadNVDState()
	s.set("nvdcve-2.0-modified", yearDoc("2002", "CVE-2002-0001", 6))
	s.set("nvdcve-2.0-recent", yearDoc("2002", "CVE-2002-0001", 7))
	s.set("nvdcve-2.0-2003", yearDoc("2003", "CVE-2003-0001", 6))
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("apiKey") != "test-key" {
			t.Error("missing API key header")
		}
		if r.URL.Query().Get("startIndex") != "0" || r.URL.Query().Get("lastModStartDate") != "2002-05-31T23:00:00.000Z" {
			t.Error("unexpected API query", r.URL.RawQuery)
		}
		fmt.Fprint(w, `{"totalResults":3,"startIndex":0,"resultsPerPage":3,"vulnerabilities":[{"cve":{"id":"CVE-2002-0001","lastModified":"2002-06-02T00:00:00.000","vulnStatus":"Rejected"}},{"cve":{"id":"CVE-2003-0001","lastModified":"2002-06-04T00:00:00.000","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9}}]}}},{"cve":{"id":"CVE-2003-0001","lastModified":"2002-06-03T00:00:00.000","vulnStatus":"Rejected"}}]}`)
	}))
	defer api.Close()
	c.NVDBaseURL = api.URL
	c.NVDAPIKey = "test-key"
	sum := runUpdate(t, c, now.Add(9*24*time.Hour))
	if !sum.GapUpdate || sum.CVEsApplied != 3 || s.hit("/nvdcve-2.0-2002.json.gz") != 1 || s.hit("/nvdcve-2.0-2003.json.gz") != 1 {
		t.Fatalf("unexpected update: %+v", sum)
	}
	overlay, err := c.loadNVDOverlay()
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := overlay["CVE-2002-0001"]; !ok || v != nil {
		t.Fatal("rejection missing")
	}
	if v := overlay["CVE-2003-0001"]; v == nil || v.Score != 9 {
		t.Fatal("newest record missing")
	}
	after, _ := c.loadNVDState()
	if before.ModifiedHash == after.ModifiedHash || before.RecentHash == after.RecentHash {
		t.Fatal("feed hashes not updated")
	}
	modifiedHits, recentHits := s.hit("/nvdcve-2.0-modified.json.gz"), s.hit("/nvdcve-2.0-recent.json.gz")
	next := runUpdate(t, c, now.Add(10*24*time.Hour))
	if !next.UpToDate || s.hit("/nvdcve-2.0-modified.json.gz") != modifiedHits || s.hit("/nvdcve-2.0-recent.json.gz") != recentHits {
		t.Fatalf("expected no-op after gap: %+v", next)
	}
}

func TestNVDGapPaginationAndFallback(t *testing.T) {
	for _, mode := range []string{"pages", "cap", "503", "403", "corrupt"} {
		t.Run(mode, func(t *testing.T) {
			s := newNVDServer(t, updateDocs())
			c := s.client(t)
			now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
			runUpdate(t, c, now)
			old, _ := c.nvdPublishedDir()
			calls := 0
			sleeps := 0
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				switch mode {
				case "cap":
					fmt.Fprint(w, `{"totalResults":30001,"startIndex":0,"resultsPerPage":0,"vulnerabilities":[]}`)
					return
				case "503":
					w.WriteHeader(503)
					return
				case "403":
					w.WriteHeader(403)
					return
				}
				if r.URL.Query().Get("startIndex") == "0" {
					fmt.Fprint(w, `{"totalResults":2001,"startIndex":0,"resultsPerPage":2000,"vulnerabilities":[`)
					for i := 0; i < 2000; i++ {
						if i > 0 {
							fmt.Fprint(w, ",")
						}
						fmt.Fprintf(w, `{"cve":{"id":"CVE-2002-%04d","lastModified":"2002-06-02T00:00:00Z","vulnStatus":"Rejected"}}`, i)
					}
					fmt.Fprint(w, `]}`)
					return
				}
				if mode == "corrupt" {
					fmt.Fprint(w, `{`)
					return
				}
				fmt.Fprint(w, `{"totalResults":2001,"startIndex":2000,"resultsPerPage":1,"vulnerabilities":[{"cve":{"id":"CVE-2002-9999","lastModified":"2002-06-02T00:00:00Z","vulnStatus":"Rejected"}}]}`)
			}))
			defer api.Close()
			c.NVDBaseURL = api.URL
			c.NVDGapSleep = func(context.Context, time.Duration) error { sleeps++; return nil }
			if mode == "corrupt" {
				s.mu.Lock()
				delete(s.feeds, "nvdcve-2.0-2002")
				s.mu.Unlock()
			}
			sum, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now.Add(9 * 24 * time.Hour)})
			if mode == "corrupt" {
				if err == nil {
					t.Fatal("expected full refresh failure")
				}
				current, _ := c.nvdPublishedDir()
				if current != old {
					t.Fatal("partial generation published")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if mode == "pages" {
				if !sum.GapUpdate || calls != 2 || sleeps != 1 {
					t.Fatalf("pagination: %+v calls %d sleeps %d", sum, calls, sleeps)
				}
			} else if sum.GapUpdate {
				t.Fatal("expected full fallback")
			}
			if mode == "503" && (calls != 2 || sleeps != 1) {
				t.Fatal("retry spacing missing")
			}
		})
	}
}

func TestNVDGapRequestTimeoutFallsBack(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	s.set("nvdcve-2.0-2002", yearDoc("2002", "CVE-2002-0001", 6))
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer api.Close()
	c.NVDBaseURL = api.URL
	c.NVDUpdateTimeout = 50 * time.Millisecond
	ctx := context.Background()
	sum, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now.Add(9 * 24 * time.Hour)})
	if err != nil || ctx.Err() != nil || sum.GapUpdate || s.hit("/nvdcve-2.0-2002.json.gz") != 2 {
		t.Fatalf("timeout fallback: summary %+v, error %v, parent error %v, yearly downloads %d", sum, err, ctx.Err(), s.hit("/nvdcve-2.0-2002.json.gz"))
	}
}

func TestNVDGapAgeBoundaries(t *testing.T) {
	for _, tc := range []struct {
		age time.Duration
		api bool
	}{{8 * 24 * time.Hour, false}, {90 * 24 * time.Hour, true}, {91 * 24 * time.Hour, false}} {
		t.Run(tc.age.String(), func(t *testing.T) {
			s := newNVDServer(t, updateDocs())
			c := s.client(t)
			now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
			runUpdate(t, c, now)
			calls := 0
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				fmt.Fprint(w, `{"totalResults":0,"startIndex":0,"resultsPerPage":0,"vulnerabilities":[]}`)
			}))
			defer api.Close()
			c.NVDBaseURL = api.URL
			runUpdate(t, c, now.Add(tc.age))
			if (calls > 0) != tc.api {
				t.Fatalf("API calls: %d", calls)
			}
		})
	}
}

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

func TestNVDGapMissingYearFallsBack(t *testing.T) {
	s := newNVDServer(t, updateDocs())
	c := s.client(t)
	now := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	runUpdate(t, c, now)
	dir, _ := c.nvdPublishedDir()
	if err := os.Remove(filepath.Join(dir, "nvdcve-2.0-2002.json.gz")); err != nil {
		t.Fatal(err)
	}
	calls := 0
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ }))
	defer api.Close()
	c.NVDBaseURL = api.URL
	sum := runUpdate(t, c, now.Add(10*24*time.Hour))
	if sum.GapUpdate || calls != 0 || !c.hasNVDYearBlob("2002") || s.hit("/nvdcve-2.0-2002.json.gz") != 2 {
		t.Fatalf("missing year not restored: %+v, API calls %d", sum, calls)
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
