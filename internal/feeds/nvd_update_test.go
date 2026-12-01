package feeds

import (
	"bytes"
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
	"io"
)

// nvdServer is a synthetic NVD feed origin: it serves a gzip body and matching
// .meta for each configured feed base (e.g. "nvdcve-2.0-2003"), 404s everything
// else (so year probing stops), and records request paths. All CVE records are
// synthetic.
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
	for base, doc := range docs {
		s.set(base, doc)
	}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits[r.URL.Path]++
		path := strings.TrimPrefix(r.URL.Path, "/")
		var base, kind string
		switch {
		case strings.HasSuffix(path, ".meta"):
			base, kind = strings.TrimSuffix(path, ".meta"), "meta"
		case strings.HasSuffix(path, ".json.gz"):
			base, kind = strings.TrimSuffix(path, ".json.gz"), "gz"
		}
		f, ok := s.feeds[base]
		s.mu.Unlock()
		if kind == "" || !ok {
			http.NotFound(w, r)
			return
		}
		if kind == "meta" {
			_, _ = w.Write([]byte(f.meta))
		} else {
			_, _ = w.Write(f.body)
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *nvdServer) set(base, doc string) {
	body, meta := gzipFeed(doc)
	s.mu.Lock()
	s.feeds[base] = nvdServerFeed{body, meta}
	s.mu.Unlock()
}

func (s *nvdServer) hit(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[path]
}

func (s *nvdServer) client(t *testing.T) *Client {
	t.Helper()
	ch, err := cache.New(cache.Config{Root: t.TempDir(), HTTPClient: s.srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(ch)
	c.NVDFeedURL = s.srv.URL
	return c
}

func yearDoc(year, cve string, score float64) string {
	return `{"vulnerabilities":[{"cve":{"id":"` + cve + `","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":` + ftoa(score) + `}}]}}}]}`
}

func ftoa(f float64) string {
	switch f {
	case 3:
		return "3.0"
	case 5:
		return "5.0"
	case 6:
		return "6.0"
	case 7.5:
		return "7.5"
	case 9:
		return "9.0"
	}
	return "7.5"
}

func TestUpdateNVDColdDownloadsEveryYear(t *testing.T) {
	docs := map[string]string{
		"nvdcve-2.0-2002": yearDoc("2002", "CVE-2002-0001", 3),
		"nvdcve-2.0-2003": yearDoc("2003", "CVE-2003-0001", 7.5),
		"nvdcve-2.0-2004": yearDoc("2004", "CVE-2004-0001", 9),
	}
	s := newNVDServer(t, docs)
	c := s.client(t)

	now := time.Date(2004, 6, 1, 0, 0, 0, 0, time.UTC)
	summary, err := c.UpdateNVD(context.Background(), NVDUpdateOptions{Now: now})
	if err != nil {
		t.Fatal(err)
	}

	var wantEstimate int64
	for base := range docs {
		m, ok := c.fetchNVDMeta(context.Background(), base)
		if !ok {
			t.Fatalf("meta for %s", base)
		}
		wantEstimate += m.gzSize
	}
	if summary.EstimatedBytes != wantEstimate {
		t.Fatalf("estimate %d, want %d (sum of meta gzSize)", summary.EstimatedBytes, wantEstimate)
	}
	if len(summary.YearsUpdated) != 3 {
		t.Fatalf("years updated: %v", summary.YearsUpdated)
	}
	for y := range docs {
		if s.hit("/"+y+".json.gz") != 1 {
			t.Fatalf("%s downloaded %d times", y, s.hit("/"+y+".json.gz"))
		}
	}

	// State and indexes are written; enrichment then works offline.
	st, err := c.loadNVDState()
	if err != nil || len(st.Years) != 3 {
		t.Fatalf("state: %+v %v", st, err)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2003-0001", Exposure: correlate.VulnerableNoFix}}}
	before := s.hit("/nvdcve-2.0-2003.json.gz") + s.hit("/nvdcve-2.0-2003.meta")
	c.EnrichNVD(context.Background(), &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 7.5 {
		t.Fatalf("offline enrichment: %+v", res.Findings[0])
	}
	if after := s.hit("/nvdcve-2.0-2003.json.gz") + s.hit("/nvdcve-2.0-2003.meta"); after != before {
		t.Fatalf("enrichment hit the network: %d != %d", after, before)
	}
}

func TestUpdateNVDIncrementalAppliesModified(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025": yearDoc("2025", "CVE-2025-0001", 5),
		// modified changes CVE-2025-0001 to 9.0, rejects CVE-2025-0009, adds 0002.
		"nvdcve-2.0-modified": `{"vulnerabilities":[{"cve":{"id":"CVE-2025-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.0}}]}}},{"cve":{"id":"CVE-2025-0009","vulnStatus":"Rejected"}},{"cve":{"id":"CVE-2025-0002","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":6.0}}]}}}]}`,
		"nvdcve-2.0-recent":   `{"vulnerabilities":[]}`,
	})
	c := s.client(t)
	ctx := context.Background()

	// Seed a base and an update-state dated one day ago (inside the 8-day window).
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-24 * time.Hour).Format(time.RFC3339), Years: []string{"2025"}, ModifiedHash: "stale"}); err != nil {
		t.Fatal(err)
	}
	gzBefore := s.hit("/nvdcve-2.0-2025.json.gz")

	summary, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if !summary.Incremental {
		t.Fatalf("expected incremental update: %+v", summary)
	}
	if s.hit("/nvdcve-2.0-2025.json.gz") != gzBefore {
		t.Fatalf("yearly feed re-downloaded during incremental update")
	}
	if s.hit("/nvdcve-2.0-modified.json.gz") != 1 {
		t.Fatalf("modified feed not applied: %v", s.hits)
	}

	res := correlate.Result{Findings: []correlate.Finding{
		{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}, // overlay overrides 5.0 -> 9.0
		{CVE: "CVE-2025-0002", Exposure: correlate.VulnerableNoFix}, // new via overlay -> 6.0
		{CVE: "CVE-2025-0009", Exposure: correlate.VulnerableNoFix}, // rejected -> no severity
	}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 9.0 {
		t.Fatalf("score update not applied: %+v", res.Findings[0])
	}
	if res.Findings[1].CVSSBaseScore == nil || *res.Findings[1].CVSSBaseScore != 6.0 {
		t.Fatalf("new CVE not applied: %+v", res.Findings[1])
	}
	if res.Findings[2].CVSSBaseScore != nil {
		t.Fatalf("rejected CVE should not be enriched: %+v", res.Findings[2])
	}

	// Running again with the modified feed unchanged downloads essentially nothing.
	modBefore := s.hit("/nvdcve-2.0-modified.json.gz")
	again, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if !again.UpToDate {
		t.Fatalf("expected up-to-date: %+v", again)
	}
	if s.hit("/nvdcve-2.0-modified.json.gz") != modBefore {
		t.Fatalf("modified feed re-downloaded when unchanged")
	}
}

func TestUpdateNVDAfterWindowReDownloadsOnlyChanged(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2024": yearDoc("2024", "CVE-2024-0001", 5),
		"nvdcve-2.0-2025": yearDoc("2025", "CVE-2025-0001", 5),
	})
	c := s.client(t)
	ctx := context.Background()

	for _, y := range []string{"2024", "2025"} {
		if _, _, err := c.FetchNVDYearForUpdate(ctx, y, nil); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	// Last update 9 days ago: outside the 8-day modified window.
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-9 * 24 * time.Hour).Format(time.RFC3339), Years: []string{"2024", "2025"}}); err != nil {
		t.Fatal(err)
	}
	// 2025 changes; 2024 does not; a new 2026 is published (found by probing).
	s.set("nvdcve-2.0-2025", yearDoc("2025", "CVE-2025-0001", 9))
	s.set("nvdcve-2.0-2026", yearDoc("2026", "CVE-2026-0001", 7.5))

	gz24, gz25 := s.hit("/nvdcve-2.0-2024.json.gz"), s.hit("/nvdcve-2.0-2025.json.gz")
	if _, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	if s.hit("/nvdcve-2.0-2024.json.gz") != gz24 {
		t.Fatalf("unchanged 2024 was re-downloaded")
	}
	if s.hit("/nvdcve-2.0-2025.json.gz") != gz25+1 {
		t.Fatalf("changed 2025 was not re-downloaded exactly once")
	}
	if s.hit("/nvdcve-2.0-2026.json.gz") != 1 {
		t.Fatalf("newly published 2026 was not downloaded: %v", s.hits)
	}

	// The refreshed 2025 score is visible offline.
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 9.0 {
		t.Fatalf("refreshed score not visible: %+v", res.Findings[0])
	}
}

func TestUpdateNVDFallbackKeepsPreviousCache(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025": yearDoc("2025", "CVE-2025-0001", 7.5),
	})
	c := s.client(t)
	ctx := context.Background()

	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-30 * 24 * time.Hour).Format(time.RFC3339), Years: []string{"2025"}}); err != nil {
		t.Fatal(err)
	}

	// Serve a changed descriptor (so a download is attempted) whose body does not
	// match it: the validated download is rejected and the previous cache is kept.
	oldBody, _ := gzipFeed(yearDoc("2025", "CVE-2025-0001", 7.5))
	_, newMeta := gzipFeed(yearDoc("2025", "CVE-2025-0001", 9))
	s.mu.Lock()
	s.feeds["nvdcve-2.0-2025"] = nvdServerFeed{body: oldBody, meta: newMeta}
	s.mu.Unlock()

	if _, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now}); err != nil {
		t.Fatalf("update should keep a usable base, got %v", err)
	}
	// The old, validated score is still what enrichment sees.
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 7.5 {
		t.Fatalf("fallback lost the previous data: %+v", res.Findings[0])
	}
}

func TestUpdateNVDPartialRefreshKeepsStateAndOverlay(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2024": yearDoc("2024", "CVE-2024-0001", 5),
		"nvdcve-2.0-2025": yearDoc("2025", "CVE-2025-0001", 5),
	})
	c := s.client(t)
	ctx := context.Background()
	for _, y := range []string{"2024", "2025"} {
		if _, _, err := c.FetchNVDYearForUpdate(ctx, y, nil); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	oldStamp := now.Add(-9 * 24 * time.Hour).Format(time.RFC3339)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: oldStamp, Years: []string{"2024", "2025"}}); err != nil {
		t.Fatal(err)
	}
	updated := NVDSeverity{Score: 9.0, Version: "3.1", Type: "Primary"}
	if err := c.writeNVDOverlay(map[string]*NVDSeverity{"CVE-2025-0001": &updated}); err != nil {
		t.Fatal(err)
	}

	// 2025 cannot be confirmed: changed descriptor, body does not match, so the
	// download fails and last-known-good remains. The refresh is incomplete.
	oldBody, _ := gzipFeed(yearDoc("2025", "CVE-2025-0001", 5))
	_, newMeta := gzipFeed(yearDoc("2025", "CVE-2025-0001", 9))
	s.mu.Lock()
	s.feeds["nvdcve-2.0-2025"] = nvdServerFeed{body: oldBody, meta: newMeta}
	s.mu.Unlock()

	summary, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now})
	if err != nil {
		t.Fatalf("usable base should be kept: %v", err)
	}
	if len(summary.YearsFailed) == 0 {
		t.Fatalf("expected a failed year: %+v", summary)
	}
	st, err := c.loadNVDState()
	if err != nil {
		t.Fatal(err)
	}
	if st.LastUpdate != oldStamp {
		t.Fatalf("incomplete refresh advanced LastUpdate: %+v", st)
	}
	overlay, err := c.loadNVDOverlay()
	if err != nil || overlay["CVE-2025-0001"] == nil || overlay["CVE-2025-0001"].Score != 9.0 {
		t.Fatalf("overlay was cleared: %+v %v", overlay, err)
	}
}

func TestUpdateNVDWithdrawnScoreRemoved(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025":     yearDoc("2025", "CVE-2025-0001", 7.5),
		"nvdcve-2.0-modified": `{"vulnerabilities":[{"cve":{"id":"CVE-2025-0001","vulnStatus":"Analyzed","metrics":{}}}]}`,
		"nvdcve-2.0-recent":   `{"vulnerabilities":[]}`,
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-24 * time.Hour).Format(time.RFC3339), Years: []string{"2025"}, ModifiedHash: "stale"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore != nil {
		t.Fatalf("withdrawn score still applied: %+v", res.Findings[0])
	}
}

func TestNVDLocalBaseStatusIgnoresJunkFiles(t *testing.T) {
	cch, err := cache.New(cache.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(cch)
	dir := filepath.Join(cch.Root(), "nvd")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nvdcve-2.0-2024.json.gz"), []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	exists, _ := c.NVDLocalBaseStatus(time.Now())
	if exists {
		t.Fatal("a junk yearly filename must not count as a usable NVD database")
	}
}

func TestUpdateNVDIncrementalDownloadsNewYearWithEstimate(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025":     yearDoc("2025", "CVE-2025-0001", 5),
		"nvdcve-2.0-2026":     yearDoc("2026", "CVE-2026-0001", 6),
		"nvdcve-2.0-modified": `{"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":6.0}}]}}}]}`,
		"nvdcve-2.0-recent":   `{"vulnerabilities":[]}`,
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-24 * time.Hour).Format(time.RFC3339), Years: []string{"2025"}, ModifiedHash: "stale"}); err != nil {
		t.Fatal(err)
	}
	gz25 := s.hit("/nvdcve-2.0-2025.json.gz")
	var buf bytes.Buffer
	summary, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now, Out: &buf})
	if err != nil {
		t.Fatal(err)
	}
	if s.hit("/nvdcve-2.0-2025.json.gz") != gz25 {
		t.Fatalf("2025 re-downloaded during incremental update")
	}
	if s.hit("/nvdcve-2.0-2026.json.gz") != 1 {
		t.Fatalf("new year 2026 was not downloaded: %v", s.hits)
	}
	if len(summary.YearsUpdated) == 0 {
		t.Fatalf("expected 2026 to be reported as updated: %+v", summary)
	}
	out := buf.String()
	if !strings.Contains(out, "2026") || !strings.Contains(out, "about") {
		t.Fatalf("missing size estimate/progress for the new year: %q", out)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2026-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 6.0 {
		t.Fatalf("new year CVE not enriched: %+v", res.Findings[0])
	}
}

func TestUpdateNVDMissingBlobIsRedownloaded(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025": yearDoc("2025", "CVE-2025-0001", 7.5),
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-9 * 24 * time.Hour).Format(time.RFC3339), Years: []string{"2025"}}); err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(c.cache.Root(), "nvd", "nvdcve-2.0-2025.json.gz")
	if err := os.Remove(blob); err != nil {
		t.Fatal(err)
	}
	gzBefore := s.hit("/nvdcve-2.0-2025.json.gz")
	if _, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	if s.hit("/nvdcve-2.0-2025.json.gz") != gzBefore+1 {
		t.Fatalf("missing blob was not re-downloaded: %v", s.hits)
	}
}

func TestUpdateNVDMissingStatedYearForcesFullRefresh(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2024":     yearDoc("2024", "CVE-2024-0001", 5),
		"nvdcve-2.0-2025":     yearDoc("2025", "CVE-2025-0001", 5),
		"nvdcve-2.0-modified": `{"vulnerabilities":[]}`,
		"nvdcve-2.0-recent":   `{"vulnerabilities":[]}`,
	})
	c := s.client(t)
	ctx := context.Background()
	for _, y := range []string{"2024", "2025"} {
		if _, _, err := c.FetchNVDYearForUpdate(ctx, y, nil); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-24 * time.Hour).Format(time.RFC3339), Years: []string{"2024", "2025"}, ModifiedHash: "stale"}); err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(c.cache.Root(), "nvd", "nvdcve-2.0-2025.json.gz")
	if err := os.Remove(blob); err != nil {
		t.Fatal(err)
	}
	gz25 := s.hit("/nvdcve-2.0-2025.json.gz")
	summary, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Incremental {
		t.Fatalf("missing stated year should force a full refresh: %+v", summary)
	}
	if s.hit("/nvdcve-2.0-2025.json.gz") != gz25+1 {
		t.Fatalf("missing 2025 was not re-downloaded: %v", s.hits)
	}
}

func TestEnrichNVDSkipsCorruptOverlay(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025":     yearDoc("2025", "CVE-2025-0001", 7.5),
		"nvdcve-2.0-modified": `{"vulnerabilities":[{"cve":{"id":"CVE-2025-0001","vulnStatus":"Analyzed","metrics":{}}}]}`,
		"nvdcve-2.0-recent":   `{"vulnerabilities":[]}`,
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-24 * time.Hour).Format(time.RFC3339), Years: []string{"2025"}, ModifiedHash: "stale"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	// Overlay now withdraws CVE-2025-0001. Corrupt it and ensure enrichment
	// does not fall back to the yearly 7.5 score.
	overlay := filepath.Join(c.cache.Root(), "nvd", nvdOverlayName)
	if err := os.WriteFile(overlay, []byte("not-an-overlay\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore != nil {
		t.Fatalf("corrupt overlay must not restore the yearly score: %+v", res.Findings[0])
	}
	if len(res.Coverage) == 0 {
		t.Fatal("expected a coverage notice for the corrupt overlay")
	}
	// A subsequent update should rebuild the overlay and drop the withdrawn score.
	if _, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	res = correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore != nil {
		t.Fatalf("rebuilt overlay should still withdraw the score: %+v", res.Findings[0])
	}
}

func TestUpdateNVDCorruptOverlayRebuildsFromModified(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025":     yearDoc("2025", "CVE-2025-0001", 7.5),
		"nvdcve-2.0-modified": `{"vulnerabilities":[{"cve":{"id":"CVE-2025-0001","vulnStatus":"Analyzed","metrics":{}}}]}`,
		"nvdcve-2.0-recent":   `{"vulnerabilities":[]}`,
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-24 * time.Hour).Format(time.RFC3339), Years: []string{"2025"}, ModifiedHash: "stale"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.cache.Root(), "nvd", nvdOverlayName), []byte("not-an-overlay\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.loadNVDOverlay(); err != nil {
		t.Fatalf("overlay should have been rebuilt: %v", err)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore != nil {
		t.Fatalf("rebuilt overlay should still withdraw the score: %+v", res.Findings[0])
	}
}

func TestUpdateNVDPrimaryMissingUsesLKGThenRedownloads(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025": yearDoc("2025", "CVE-2025-0001", 7.5),
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	// Make the primary look current (sidecar hash matches) but remove the
	// primary blob so only last-known-good (if any) or nothing remains for
	// HasPrimary. Seed LKG by doing a successful fetch then swapping? The first
	// fetch has no LKG. Promote by writing a second successful version then
	// deleting the primary blob and restoring the old sidecar hash... Simpler:
	// delete the primary blob; if LKG is absent, HasPrimary is false and we
	// must re-download even when a stale sidecar remains.
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-9 * 24 * time.Hour).Format(time.RFC3339), Years: []string{"2025"}}); err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(c.cache.Root(), "nvd", "nvdcve-2.0-2025.json.gz")
	if err := os.Remove(blob); err != nil {
		t.Fatal(err)
	}
	gzBefore := s.hit("/nvdcve-2.0-2025.json.gz")
	if _, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	if s.hit("/nvdcve-2.0-2025.json.gz") != gzBefore+1 {
		t.Fatalf("year with only a sidecar / LKG was not re-downloaded: %v", s.hits)
	}
}

func TestUpdateNVDFailedNewYearDoesNotAdvanceState(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025":     yearDoc("2025", "CVE-2025-0001", 5),
		"nvdcve-2.0-modified": `{"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":6.0}}]}}}]}`,
		"nvdcve-2.0-recent":   `{"vulnerabilities":[]}`,
	})
	// 2026 descriptor is present but the body does not match it, so the new-year
	// download fails validation.
	oldBody, _ := gzipFeed(yearDoc("2026", "CVE-2026-0001", 5))
	_, newMeta := gzipFeed(yearDoc("2026", "CVE-2026-0001", 6))
	s.mu.Lock()
	s.feeds["nvdcve-2.0-2026"] = nvdServerFeed{body: oldBody, meta: newMeta}
	s.mu.Unlock()

	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	oldStamp := now.Add(-24 * time.Hour).Format(time.RFC3339)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: oldStamp, Years: []string{"2025"}}); err != nil {
		t.Fatal(err)
	}
	summary, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now})
	if err != nil {
		t.Fatalf("usable base should be kept: %v", err)
	}
	if len(summary.YearsFailed) == 0 {
		t.Fatalf("expected 2026 to be recorded as failed: %+v", summary)
	}
	st, err := c.loadNVDState()
	if err != nil {
		t.Fatal(err)
	}
	if st.LastUpdate != oldStamp {
		t.Fatalf("failed new-year download advanced LastUpdate: %+v", st)
	}
}

func TestUpdateNVDMissingOverlayTriggersYearlyRecovery(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025":     yearDoc("2025", "CVE-2025-0001", 7.5),
		"nvdcve-2.0-modified": `{"vulnerabilities":[{"cve":{"id":"CVE-2025-0001","vulnStatus":"Analyzed","metrics":{}}}]}`,
		"nvdcve-2.0-recent":   `{"vulnerabilities":[]}`,
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-24 * time.Hour).Format(time.RFC3339), Years: []string{"2025"}, ModifiedHash: "stale"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	overlay := filepath.Join(c.cache.Root(), "nvd", nvdOverlayName)
	if err := os.Remove(overlay); err != nil {
		t.Fatal(err)
	}
	// A missing overlay after an incremental update must refresh yearly feeds
	// (not just re-apply the 8-day modified feed) and then rebuild the overlay.
	metaBefore := s.hit("/nvdcve-2.0-2025.meta")
	if _, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	if s.hit("/nvdcve-2.0-2025.meta") <= metaBefore {
		t.Fatalf("missing overlay did not trigger a yearly refresh: %v", s.hits)
	}
	if _, err := c.loadNVDOverlay(); err != nil {
		t.Fatalf("overlay should have been rebuilt: %v", err)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore != nil {
		t.Fatalf("rebuilt overlay should still withdraw the score: %+v", res.Findings[0])
	}
}

func TestEnrichNVDSkipsMissingOverlayWhenModifiedApplied(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025": yearDoc("2025", "CVE-2025-0001", 7.5),
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-24 * time.Hour).Format(time.RFC3339), Years: []string{"2025"}, ModifiedHash: "applied"}); err != nil {
		t.Fatal(err)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore != nil {
		t.Fatalf("missing applied overlay must not restore the yearly score: %+v", res.Findings[0])
	}
	if len(res.Coverage) == 0 {
		t.Fatal("expected a coverage notice for the missing overlay")
	}
}

func TestUpdateNVDIncompleteRecoveryDoesNotWriteOverlay(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025":     yearDoc("2025", "CVE-2025-0001", 7.5),
		"nvdcve-2.0-modified": `{"vulnerabilities":[{"cve":{"id":"CVE-2025-0001","vulnStatus":"Analyzed","metrics":{}}}]}`,
		"nvdcve-2.0-recent":   `{"vulnerabilities":[]}`,
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	oldStamp := now.Add(-24 * time.Hour).Format(time.RFC3339)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: oldStamp, Years: []string{"2025"}, ModifiedHash: "applied"}); err != nil {
		t.Fatal(err)
	}
	// Make the cached year unrefreshable so recovery cannot complete.
	s.mu.Lock()
	delete(s.feeds, "nvdcve-2.0-2025")
	s.mu.Unlock()
	summary, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now})
	if err != nil {
		t.Fatalf("usable base should be kept: %v", err)
	}
	if len(summary.YearsFailed) == 0 {
		t.Fatalf("expected 2025 refresh to fail: %+v", summary)
	}
	if c.nvdOverlayPresent() {
		t.Fatal("incomplete recovery must not write an overlay from the modified feed alone")
	}
	st, err := c.loadNVDState()
	if err != nil {
		t.Fatal(err)
	}
	if st.LastUpdate != oldStamp {
		t.Fatalf("incomplete recovery advanced LastUpdate: %+v", st)
	}
	// A later update must still take the yearly recovery path.
	s.mu.Lock()
	body, meta := gzipFeed(yearDoc("2025", "CVE-2025-0001", 7.5))
	s.feeds["nvdcve-2.0-2025"] = nvdServerFeed{body: body, meta: meta}
	s.mu.Unlock()
	metaBefore := s.hit("/nvdcve-2.0-2025.meta")
	if _, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	if s.hit("/nvdcve-2.0-2025.meta") <= metaBefore {
		t.Fatalf("next update did not retry the yearly recovery: %v", s.hits)
	}
	if !c.nvdOverlayPresent() {
		t.Fatal("successful recovery should rebuild the overlay")
	}
}

func TestMergeNVDOverlayDeltas(t *testing.T) {
	baseUps := map[string]NVDSeverity{"CVE-2025-0001": {Score: 1.0}, "CVE-2025-0002": {Score: 2.0}}
	baseRej := []string{"CVE-2025-0003"}
	overUps := map[string]NVDSeverity{"CVE-2025-0001": {Score: 9.0}, "CVE-2025-0003": {Score: 8.0}}
	overRej := []string{"CVE-2025-0002"}
	ups, rej := mergeNVDOverlayDeltas(baseUps, baseRej, overUps, overRej)
	if ups["CVE-2025-0001"].Score != 9.0 {
		t.Fatalf("later upsert should win: %+v", ups)
	}
	if _, ok := ups["CVE-2025-0002"]; ok {
		t.Fatalf("later rejection should drop the earlier score: %+v", ups)
	}
	if ups["CVE-2025-0003"].Score != 8.0 {
		t.Fatalf("later upsert should replace an earlier rejection: %+v", ups)
	}
	if len(rej) != 1 || rej[0] != "CVE-2025-0002" {
		t.Fatalf("unexpected rejections: %v", rej)
	}
}

func TestUpdateNVDModifiedWinsOverRecent(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025": yearDoc("2025", "CVE-2025-0001", 5),
		"nvdcve-2.0-modified": `{"vulnerabilities":[` +
			`{"cve":{"id":"CVE-2025-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.0}}]}}},` +
			`{"cve":{"id":"CVE-2025-0002","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":8.0}}]}}},` +
			`{"cve":{"id":"CVE-2025-0003","vulnStatus":"Rejected","metrics":{}}}` +
			`]}`,
		"nvdcve-2.0-recent": `{"vulnerabilities":[` +
			`{"cve":{"id":"CVE-2025-0001","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":1.0}}]}}},` +
			`{"cve":{"id":"CVE-2025-0002","vulnStatus":"Rejected","metrics":{}}},` +
			`{"cve":{"id":"CVE-2025-0003","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":7.0}}]}}}` +
			`]}`,
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-24 * time.Hour).Format(time.RFC3339), Years: []string{"2025"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	res := correlate.Result{Findings: []correlate.Finding{
		{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix},
		{CVE: "CVE-2025-0002", Exposure: correlate.VulnerableNoFix},
		{CVE: "CVE-2025-0003", Exposure: correlate.VulnerableNoFix},
	}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 9.0 {
		t.Fatalf("modified score should beat recent: %+v", res.Findings[0])
	}
	if res.Findings[1].CVSSBaseScore == nil || *res.Findings[1].CVSSBaseScore != 8.0 {
		t.Fatalf("modified score should beat a recent rejection: %+v", res.Findings[1])
	}
	if res.Findings[2].CVSSBaseScore != nil {
		t.Fatalf("modified rejection should beat a recent score: %+v", res.Findings[2])
	}
}

func TestReconcileOverlayKeepsUnchangedYearEntries(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025":     yearDoc("2025", "CVE-2025-0001", 7.5),
		"nvdcve-2.0-modified": `{"vulnerabilities":[]}`,
		"nvdcve-2.0-recent":   `{"vulnerabilities":[]}`,
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	if err := c.writeNVDOverlay(map[string]*NVDSeverity{"CVE-2025-0001": nil}); err != nil {
		t.Fatal(err)
	}
	// Complete refresh of the already-cached year: the yearly blob is unchanged,
	// so the withdrawal in the overlay must be kept. The current modified feed
	// no longer contains that CVE (it has aged out of the 8-day window).
	summary, err := c.refreshNVDYearList(ctx, io.Discard, now, []string{"2025"}, c.nvdCachePath(), false, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(summary.YearsFailed) != 0 {
		t.Fatalf("refresh should be complete: %+v", summary)
	}
	overlay, err := c.loadNVDOverlay()
	if err != nil {
		t.Fatal(err)
	}
	if rec, ok := overlay["CVE-2025-0001"]; !ok || rec != nil {
		t.Fatalf("unchanged-year overlay withdrawal was dropped: %+v", overlay)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore != nil {
		t.Fatalf("stale yearly refresh restored an older score: %+v", res.Findings[0])
	}
}

func TestReconcileOverlayDropsEntriesForRedownloadedYears(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025":     yearDoc("2025", "CVE-2025-0001", 7.5),
		"nvdcve-2.0-modified": `{"vulnerabilities":[]}`,
		"nvdcve-2.0-recent":   `{"vulnerabilities":[]}`,
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	// Overlay still has the old 7.5; the re-downloaded yearly feed is 9.0.
	old := NVDSeverity{Score: 7.5, Version: "3.1", Type: "Primary"}
	if err := c.writeNVDOverlay(map[string]*NVDSeverity{"CVE-2025-0001": &old}); err != nil {
		t.Fatal(err)
	}
	s.set("nvdcve-2.0-2025", yearDoc("2025", "CVE-2025-0001", 9.0))
	if _, err := c.refreshNVDYearList(ctx, io.Discard, now, []string{"2025"}, c.nvdCachePath(), false, true); err != nil {
		t.Fatal(err)
	}
	overlay, err := c.loadNVDOverlay()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := overlay["CVE-2025-0001"]; ok {
		t.Fatalf("re-downloaded year should drop the stale overlay entry: %+v", overlay)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 9.0 {
		t.Fatalf("expected the refreshed yearly score: %+v", res.Findings[0])
	}
}

func TestUpdateNVDPartialRefreshPrunesUpdatedYearOverlay(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2024":     yearDoc("2024", "CVE-2024-0001", 5),
		"nvdcve-2.0-2025":     yearDoc("2025", "CVE-2025-0001", 5),
		"nvdcve-2.0-modified": `{"vulnerabilities":[]}`,
		"nvdcve-2.0-recent":   `{"vulnerabilities":[]}`,
	})
	c := s.client(t)
	ctx := context.Background()
	for _, y := range []string{"2024", "2025"} {
		if _, _, err := c.FetchNVDYearForUpdate(ctx, y, nil); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	oldStamp := now.Add(-9 * 24 * time.Hour).Format(time.RFC3339)
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: oldStamp, Years: []string{"2024", "2025"}}); err != nil {
		t.Fatal(err)
	}
	old24 := NVDSeverity{Score: 4.0, Version: "3.1", Type: "Primary"}
	old25 := NVDSeverity{Score: 4.0, Version: "3.1", Type: "Primary"}
	if err := c.writeNVDOverlay(map[string]*NVDSeverity{"CVE-2024-0001": &old24, "CVE-2025-0001": &old25}); err != nil {
		t.Fatal(err)
	}
	// 2025 is replaced; 2024 cannot be confirmed. The 2025 overlay entry must
	// be dropped even though LastUpdate is not advanced, so a later retry
	// does not keep overriding the new yearly score.
	s.set("nvdcve-2.0-2025", yearDoc("2025", "CVE-2025-0001", 9.0))
	oldBody, _ := gzipFeed(yearDoc("2024", "CVE-2024-0001", 5))
	_, newMeta := gzipFeed(yearDoc("2024", "CVE-2024-0001", 8))
	s.mu.Lock()
	s.feeds["nvdcve-2.0-2024"] = nvdServerFeed{body: oldBody, meta: newMeta}
	s.mu.Unlock()

	summary, err := c.refreshNVDYearList(ctx, io.Discard, now, []string{"2024", "2025"}, c.nvdCachePath(), false, true)
	if err != nil {
		t.Fatalf("usable base should be kept: %v", err)
	}
	if len(summary.YearsFailed) == 0 || len(summary.YearsUpdated) == 0 {
		t.Fatalf("expected a mixed refresh: %+v", summary)
	}
	st, err := c.loadNVDState()
	if err != nil {
		t.Fatal(err)
	}
	if st.LastUpdate != oldStamp {
		t.Fatalf("partial refresh advanced LastUpdate: %+v", st)
	}
	overlay, err := c.loadNVDOverlay()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := overlay["CVE-2025-0001"]; ok {
		t.Fatalf("updated year overlay entry was kept: %+v", overlay)
	}
	if overlay["CVE-2024-0001"] == nil || overlay["CVE-2024-0001"].Score != 4.0 {
		t.Fatalf("failed year overlay entry was dropped: %+v", overlay)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 9.0 {
		t.Fatalf("expected the refreshed yearly score: %+v", res.Findings[0])
	}

	// A retry must still prune 2025 if the first write had been recorded as
	// pending (here the first write succeeded, so 2025 stays absent).
	summary, err = c.refreshNVDYearList(ctx, io.Discard, now, []string{"2024", "2025"}, c.nvdCachePath(), false, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(summary.YearsFailed) == 0 {
		t.Fatalf("2024 should still fail: %+v", summary)
	}
	overlay, err = c.loadNVDOverlay()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := overlay["CVE-2025-0001"]; ok {
		t.Fatalf("retry restored the stale 2025 overlay entry: %+v", overlay)
	}
}

func TestUpdateNVDPendingPruneRetriedWhenYearNowUnchanged(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025":     yearDoc("2025", "CVE-2025-0001", 9.0),
		"nvdcve-2.0-modified": `{"vulnerabilities":[]}`,
		"nvdcve-2.0-recent":   `{"vulnerabilities":[]}`,
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	oldStamp := now.Add(-9 * 24 * time.Hour).Format(time.RFC3339)
	hash, ok := c.cache.CachedContentHash(nvdYearRequest(c, "2025"))
	if !ok {
		t.Fatal("expected a cached 2025 hash")
	}
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: oldStamp, Years: []string{"2025"}, PendingPrune: map[string]string{"2025": hash}}); err != nil {
		t.Fatal(err)
	}
	old := NVDSeverity{Score: 4.0, Version: "3.1", Type: "Primary"}
	if err := c.writeNVDOverlay(map[string]*NVDSeverity{"CVE-2025-0001": &old}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.refreshNVDYearList(ctx, io.Discard, now, []string{"2025"}, c.nvdCachePath(), false, true); err != nil {
		t.Fatal(err)
	}
	overlay, err := c.loadNVDOverlay()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := overlay["CVE-2025-0001"]; ok {
		t.Fatalf("pending prune was not retried for an unchanged year: %+v", overlay)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 9.0 {
		t.Fatalf("expected the yearly score after pending prune: %+v", res.Findings[0])
	}
}

func TestEnrichNVDIgnoresPendingPruneOverlayEntries(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025": yearDoc("2025", "CVE-2025-0001", 9.0),
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	hash, ok := c.cache.CachedContentHash(nvdYearRequest(c, "2025"))
	if !ok {
		t.Fatal("expected a cached 2025 hash")
	}
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-24 * time.Hour).Format(time.RFC3339), Years: []string{"2025"}, PendingPrune: map[string]string{"2025": hash}}); err != nil {
		t.Fatal(err)
	}
	old := NVDSeverity{Score: 4.0, Version: "3.1", Type: "Primary"}
	if err := c.writeNVDOverlay(map[string]*NVDSeverity{"CVE-2025-0001": &old}); err != nil {
		t.Fatal(err)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 9.0 {
		t.Fatalf("pending-prune overlay entry should not override the yearly score: %+v", res.Findings[0])
	}
}

func TestUpdateNVDIncrementalAppliesPendingPrune(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025":     yearDoc("2025", "CVE-2025-0001", 9.0),
		"nvdcve-2.0-modified": `{"vulnerabilities":[]}`,
		"nvdcve-2.0-recent":   `{"vulnerabilities":[]}`,
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	hash, ok := c.cache.CachedContentHash(nvdYearRequest(c, "2025"))
	if !ok {
		t.Fatal("expected a cached 2025 hash")
	}
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-24 * time.Hour).Format(time.RFC3339), Years: []string{"2025"}, ModifiedHash: "stale", PendingPrune: map[string]string{"2025": hash}}); err != nil {
		t.Fatal(err)
	}
	old := NVDSeverity{Score: 4.0, Version: "3.1", Type: "Primary"}
	if err := c.writeNVDOverlay(map[string]*NVDSeverity{"CVE-2025-0001": &old}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateNVD(ctx, NVDUpdateOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	st, err := c.loadNVDState()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.PendingPrune) != 0 {
		t.Fatalf("pending prune should have been applied: %+v", st)
	}
	overlay, err := c.loadNVDOverlay()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := overlay["CVE-2025-0001"]; ok {
		t.Fatalf("incremental path left the stale overlay entry: %+v", overlay)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 9.0 {
		t.Fatalf("expected the yearly score after pending prune: %+v", res.Findings[0])
	}
}

func TestEnrichNVDKeepsOverlayWhenPendingHashNotApplied(t *testing.T) {
	s := newNVDServer(t, map[string]string{
		"nvdcve-2.0-2025": yearDoc("2025", "CVE-2025-0001", 7.5),
	})
	c := s.client(t)
	ctx := context.Background()
	if _, _, err := c.FetchNVDYearForUpdate(ctx, "2025", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 6, 10, 0, 0, 0, 0, time.UTC)
	// Simulate a crash after recording the intended new hash but before the
	// yearly blob is replaced: enrichment must keep the overlay.
	if err := c.saveNVDState(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.Add(-24 * time.Hour).Format(time.RFC3339), Years: []string{"2025"}, PendingPrune: map[string]string{"2025": "not-the-current-hash"}}); err != nil {
		t.Fatal(err)
	}
	ov := NVDSeverity{Score: 9.8, Version: "3.1", Type: "Primary"}
	if err := c.writeNVDOverlay(map[string]*NVDSeverity{"CVE-2025-0001": &ov}); err != nil {
		t.Fatal(err)
	}
	res := correlate.Result{Findings: []correlate.Finding{{CVE: "CVE-2025-0001", Exposure: correlate.VulnerableNoFix}}}
	c.EnrichNVD(ctx, &res)
	if res.Findings[0].CVSSBaseScore == nil || *res.Findings[0].CVSSBaseScore != 9.8 {
		t.Fatalf("unapplied pending hash must not drop the overlay: %+v", res.Findings[0])
	}
}
