package feeds

import (
	"context"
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
	if _, e := os.Stat(old); !os.IsNotExist(e) {
		t.Fatal("old generation not collected")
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
	// Simulate a crash during GC: put the old generation back beside current.
	if e := os.Mkdir(first, 0o755); e != nil && !os.IsExist(e) {
		// first was collected; recreate a decoy with a stale overlay score
		if e = os.MkdirAll(first, 0o755); e != nil {
			t.Fatal(e)
		}
	}
	_ = os.WriteFile(filepath.Join(first, nvdOverlayName), []byte("not-an-overlay\n"), 0o644)
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2002-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(context.Background(), &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 9 {
		t.Fatalf("enrich must use current, not a leftover generation: %+v", res.Findings[0])
	}
	runUpdate(t, c, now.Add(2*time.Hour))
	if _, e := os.Stat(first); !os.IsNotExist(e) && first != cur {
		// If first path was recreated as a leftover gen dir, GC on the no-op update should remove it.
		if filepath.Base(first) != filepath.Base(cur) {
			if _, e = os.Stat(first); !os.IsNotExist(e) {
				t.Fatal("leftover generation was not collected")
			}
		}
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
