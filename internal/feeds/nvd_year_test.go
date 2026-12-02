package feeds

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

// gzipFeed compresses a synthetic NVD document and returns the gzip body and its
// matching .meta descriptor.
func gzipFeed(doc string) ([]byte, string) {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = z.Write([]byte(doc))
	_ = z.Close()
	sum := sha256.Sum256([]byte(doc))
	return b.Bytes(), fmt.Sprintf("size:%d\ngzSize:%d\nsha256:%x\n", len(doc), b.Len(), sum)
}

// All CVE records and feed responses in this test are synthetic.
func TestNVDYearCacheAndLocalEnrichment(t *testing.T) {
	doc := `{"vulnerabilities":[{"cve":{"id":"CVE-2025-1234","vulnStatus":"Analyzed","metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":5.0}},{"type":"Primary","cvssData":{"baseScore":7.5}}]}}}]}`
	good, meta := gzipFeed(doc)
	sum := sha256.Sum256([]byte(doc))
	currentMeta, currentBody := meta, good
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits[r.URL.Path]++
		if strings.HasSuffix(r.URL.Path, ".meta") {
			_, _ = w.Write([]byte(currentMeta))
		} else {
			_, _ = w.Write(currentBody)
		}
	}))
	defer srv.Close()
	cch, err := cache.New(cache.Config{Root: t.TempDir(), HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(cch)
	c.NVDFeedURL = srv.URL

	// Populate the local base through the update/download path.
	if _, _, err := c.FetchNVDYearForUpdate(context.Background(), "2025", nil); err != nil {
		t.Fatal(err)
	}
	if hits["/nvdcve-2.0-2025.meta"] != 1 || hits["/nvdcve-2.0-2025.json.gz"] != 1 {
		t.Fatalf("download requests: %v", hits)
	}

	// Enrichment must read the local base with zero NVD HTTP requests.
	score := 4.0
	res := correlate.Result{Findings: []correlate.Finding{
		{CVE: "CVE-2025-1234", Exposure: correlate.VulnerableFixAvailable},
		{CVE: "CVE-2024-1234", Exposure: correlate.NotExposed},
		{CVE: "CVE-2023-1234", Priority: "high"},
		{CVE: "CVE-2022-1234", CVSSBaseScore: &score},
	}}
	before := totalHits(hits)
	c.EnrichNVD(context.Background(), &res)
	if totalHits(hits) != before {
		t.Fatalf("enrichment made NVD requests: %v", hits)
	}
	if f := res.Findings[0]; f.CVSSBaseScore == nil || *f.CVSSBaseScore != 7.5 || f.CVSSSource != "nvd" || f.CVSSVersion != "3.1" {
		t.Fatalf("finding: %+v", f)
	}

	// An update with unchanged metadata re-reads the .meta but does not
	// re-download the yearly gzip.
	if _, _, err = c.FetchNVDYearForUpdate(context.Background(), "2025", map[string]bool{"CVE-2025-1234": true}); err != nil {
		t.Fatal(err)
	}
	if hits["/nvdcve-2.0-2025.json.gz"] != 1 {
		t.Fatalf("unchanged metadata downloaded gzip: %v", hits)
	}

	// A corrupt or mismatched new body keeps the previously validated cache.
	cases := []struct {
		name     string
		body     []byte
		metadata string
	}{
		{"truncated", good[:len(good)-5], strings.Replace(meta, fmt.Sprintf("gzSize:%d", len(good)), fmt.Sprintf("gzSize:%d", len(good)-5), 1)},
		{"gzip size", good, strings.Replace(meta, fmt.Sprintf("gzSize:%d", len(good)), "gzSize:1", 1)},
		{"uncompressed size", good, strings.Replace(meta, fmt.Sprintf("size:%d", len(doc)), "size:1", 1)},
		{"checksum", good, strings.Replace(meta, fmt.Sprintf("%x", sum), strings.Repeat("a", 64), 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			currentBody = tc.body
			currentMeta = strings.Replace(tc.metadata, fmt.Sprintf("%x", sum), strings.Repeat("b", 64), 1)
			got, fr, e := c.FetchNVDYearForUpdate(context.Background(), "2025", map[string]bool{"CVE-2025-1234": true})
			if e == nil || !fr.Available || !fr.Stale || got["CVE-2025-1234"].Score != 7.5 {
				t.Fatalf("fallback: %+v %+v %v", got, fr, e)
			}
		})
	}
}

func totalHits(hits map[string]int) int {
	n := 0
	for _, v := range hits {
		n += v
	}
	return n
}

func TestNVDInvalidJSONKeepsCache(t *testing.T) {
	// Synthetic feed bodies, driven through the download/update path.
	body, meta := gzipFeed(`{"vulnerabilities":[]}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".meta") {
			_, _ = w.Write([]byte(meta))
		} else {
			_, _ = w.Write(body)
		}
	}))
	defer srv.Close()
	ch, err := cache.New(cache.Config{Root: t.TempDir(), HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(ch)
	c.NVDFeedURL = srv.URL
	if _, _, err = c.FetchNVDYearForUpdate(context.Background(), "2024", nil); err != nil {
		t.Fatal(err)
	}
	body, meta = gzipFeed(`{"vulnerabilities":[`)
	_, fr, err := c.FetchNVDYearForUpdate(context.Background(), "2024", nil)
	if err == nil || !fr.Available || !fr.Stale {
		t.Fatalf("expected usable cache after invalid JSON: %+v %v", fr, err)
	}
}

func TestNVDEnrichNoLocalBaseIsAdvisory(t *testing.T) {
	// With no local NVD base, enrichment must not touch the network and must
	// leave findings at the uncertainty floor with an advisory coverage note.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("enrichment made an NVD request: %s", r.URL.Path)
		http.Error(w, "unavailable", http.StatusNotFound)
	}))
	defer srv.Close()
	ch, err := cache.New(cache.Config{Root: t.TempDir(), HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(ch)
	c.NVDFeedURL = srv.URL
	res := correlate.Result{Assessable: true, Findings: []correlate.Finding{{CVE: "CVE-2024-1234", Exposure: correlate.VulnerableFixAvailable}}}
	before := append([]correlate.Finding(nil), res.Findings...)
	c.EnrichNVD(context.Background(), &res)
	if !reflect.DeepEqual(before, res.Findings) {
		t.Fatalf("findings changed on failure: %+v", res.Findings)
	}
	if res.Findings[0].CVSSBaseScore != nil || len(res.Coverage) != 1 || res.Coverage[0].Blocking() || !strings.Contains(res.Coverage[0].Reason, "uncertainty floor") {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestNVDLocalEnrichmentOnlyNeededYears(t *testing.T) {
	doc := `{"vulnerabilities":[{"cve":{"id":"CVE-2024-1234","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":7.5}}]}}},{"cve":{"id":"CVE-2025-1234","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":7.5}}]}}}]}`
	body, meta := gzipFeed(doc)
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits[r.URL.Path]++
		if strings.HasSuffix(r.URL.Path, ".meta") {
			_, _ = w.Write([]byte(meta))
		} else {
			_, _ = w.Write(body)
		}
	}))
	defer srv.Close()
	ch, err := cache.New(cache.Config{Root: t.TempDir(), HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(ch)
	c.NVDFeedURL = srv.URL
	// Populate the two years enrichment will read.
	for _, y := range []string{"2024", "2025"} {
		if _, _, err := c.FetchNVDYearForUpdate(context.Background(), y, nil); err != nil {
			t.Fatal(err)
		}
	}

	score := 4.0
	res := correlate.Result{Findings: []correlate.Finding{
		{CVE: "CVE-2024-1234", Exposure: correlate.Unknown},
		{CVE: "CVE-2025-1234", Exposure: correlate.Pending},
		{CVE: "CVE-2023-1234", Priority: "high"},
		{CVE: "CVE-2022-1234", CVSSBaseScore: &score},
		{CVE: "CVE-2021-1234", Exposure: correlate.NotExposed},
	}}
	before := totalHits(hits)
	c.EnrichNVD(context.Background(), &res)
	if totalHits(hits) != before {
		t.Fatalf("enrichment made NVD requests: %v", hits)
	}
	if *res.Findings[0].CVSSBaseScore != 7.5 || *res.Findings[1].CVSSBaseScore != 7.5 || res.Findings[2].CVSSBaseScore != nil || *res.Findings[3].CVSSBaseScore != 4 || res.Findings[4].CVSSBaseScore != nil {
		t.Fatalf("findings: %+v", res.Findings)
	}
}

func TestDebianTrackerUnassignedUrgencyNVDEnrichment(t *testing.T) {
	// Synthetic tracker and NVD records, served locally.
	tracker := `{"demo":{"CVE-2025-1234":{"description":"synthetic","releases":{"bookworm":{"status":"open","urgency":"not yet assigned"}}}}}`
	advisories, err := ParseDebianTracker(strings.NewReader(tracker), "bookworm", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(advisories["demo"]) != 1 || advisories["demo"][0].Priority != "" {
		t.Fatalf("tracker: %+v", advisories)
	}
	inv := inventory.Inventory{Release: system.OSRelease{ID: "debian", VersionCodename: "bookworm"}, Packages: []dpkg.ResolvedPackage{{BinaryPackage: "demo", BinaryVersion: "1.0", SourcePackage: "demo", SourceVersion: "1.0"}}}
	res := correlate.Correlate(inv, correlate.FeedSet{Primary: []correlate.PrimarySource{{Name: "debian-tracker", Status: correlate.SourceStatus{Available: true}}}, Advisories: advisories})
	index := -1
	for i, f := range res.Findings {
		if f.CVE == "CVE-2025-1234" {
			index = i
		}
	}
	if index < 0 || res.Findings[index].Priority != "" {
		t.Fatalf("tracker findings: %+v", res.Findings)
	}
	body, meta := gzipFeed(`{"vulnerabilities":[{"cve":{"id":"CVE-2025-1234","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":7.5}}]}}}]}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".meta") {
			_, _ = w.Write([]byte(meta))
		} else {
			_, _ = w.Write(body)
		}
	}))
	defer srv.Close()
	ch, err := cache.New(cache.Config{Root: t.TempDir(), HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(ch)
	client.NVDFeedURL = srv.URL
	if _, _, err := client.FetchNVDYearForUpdate(context.Background(), "2025", nil); err != nil {
		t.Fatal(err)
	}
	client.EnrichNVD(context.Background(), &res)
	f := res.Findings[index]
	if f.Priority != "" || f.CVSSBaseScore == nil || *f.CVSSBaseScore != 7.5 || f.CVSSSource != "nvd" || f.CVSSVersion != "3.1" {
		t.Fatalf("enriched finding: %+v", f)
	}
}

// The records in this test are synthetic.
func TestNVDEarlyCVEFeedYear(t *testing.T) {
	for _, tc := range []struct{ in, want string }{{"1999", "2002"}, {"2000", "2002"}, {"2001", "2002"}, {"2002", "2002"}, {"2026", "2026"}} {
		if got := nvdFeedYear(tc.in); got != tc.want {
			t.Errorf("%s: got %s", tc.in, got)
		}
	}
	years := nvdRecordYears(map[string]NVDSeverity{"CVE-2001-1234": {}}, []string{"CVE-1999-1234", "CVE-2000-1234"})
	if len(years) != 1 || !years["2002"] {
		t.Fatalf("years: %v", years)
	}
}
