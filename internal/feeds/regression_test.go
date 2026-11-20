package feeds

import (
	"context"
	"fmt"
	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// SYNTHETIC release records omit the distro qualifier.
func TestRegressionBlocker4_OSVEcosystemWithoutDistroQualifier(t *testing.T) {
	for _, eco := range []string{"Ubuntu:24.04:LTS", "Ubuntu:Pro:24.04:LTS"} {
		t.Run(eco, func(t *testing.T) {
			record := fmt.Sprintf(`{"affected":[{"package":{"ecosystem":%q,"name":"sample","purl":"pkg:deb/ubuntu/sample"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}],"database_specific":{"cves_map":{"cves":[{"id":"CVE-SYNTHETIC"}]}}}]}`, eco)
			a, err := ParseOSVRecord(strings.NewReader(record), "noble")
			if err != nil || len(a) != 1 || a[0].Ecosystem != eco {
				t.Fatalf("advisories=%+v error=%v", a, err)
			}
		})
	}
}

func cachedClient(t *testing.T) (*Client, *time.Time, *bool) {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fail := false
	osv := archive(t)
	oval := fixture(t, "feeds/oval/com.ubuntu.noble.cve.oval-excerpt-CVE-2024-11003.xml.bz2")
	c, err := cache.New(cache.Config{Root: t.TempDir(), Clock: func() time.Time { return now }, HTTPClient: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if fail {
			return nil, fmt.Errorf("offline")
		}
		if strings.Contains(r.URL.Path, "osv") {
			return response(osv), nil
		}
		return response(oval), nil
	})}, MaxRetries: 1, Sleep: func(time.Duration) {}})
	if err != nil {
		t.Fatal(err)
	}
	f := NewClient(c)
	f.OSVURL = "https://synthetic.invalid/osv"
	f.OVALBaseURL = "https://synthetic.invalid"
	return f, &now, &fail
}

func TestRegressionBlocker2_CachedDataUsedWhenRefreshFails(t *testing.T) {
	c, now, fail := cachedClient(t)
	ctx := context.Background()
	if _, _, _, err := c.FetchOSVReport(ctx, "noble"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.FetchOVAL(ctx, "noble"); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(72 * time.Hour)
	*fail = true
	a, _, f, err := c.FetchOSVReport(ctx, "noble")
	if err == nil || !f.Available || !f.Stale || len(a) == 0 {
		t.Fatalf("OSV: %d %+v %v", len(a), f, err)
	}
	m, f, err := c.FetchOVAL(ctx, "noble")
	if err == nil || !f.Available || !f.Stale || m == nil || len(m.Definitions) == 0 {
		t.Fatalf("OVAL: %+v %v", f, err)
	}
}

func TestOVALCachedFallback(t *testing.T) {
	for _, tc := range []struct {
		name      string
		age       time.Duration
		available bool
	}{{"stale", 72 * time.Hour, true}, {"expired", 15 * 24 * time.Hour, false}} {
		t.Run(tc.name, func(t *testing.T) {
			c, now, fail := cachedClient(t)
			ctx := context.Background()
			if _, _, err := c.FetchOVAL(ctx, "noble"); err != nil {
				t.Fatal(err)
			}
			*now = now.Add(tc.age)
			*fail = true
			m, f, err := c.FetchOVAL(ctx, "noble")
			if err == nil || f.Available != tc.available || (m != nil) != tc.available || (tc.available && !f.Stale) {
				t.Fatalf("model=%v freshness=%+v error=%v", m != nil, f, err)
			}
			r := correlate.Correlate(inventoryForFallback(), correlate.FeedSet{OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: f.Available}, OVALModel: m})
			if !tc.available && (r.Assessable || len(r.Coverage) == 0) {
				t.Fatalf("missing coverage: %+v", r)
			}
		})
	}
}

func inventoryForFallback() inventory.Inventory { return inventory.Inventory{} }

// SYNTHETIC XML exercises unresolved and negated predicates.
func TestOVALSyntheticFixtures(t *testing.T) {
	for _, name := range []string{"synthetic-cycle.xml", "synthetic-unsupported-test.xml"} {
		t.Run(name, func(t *testing.T) {
			f, err := os.Open("../../testdata/feeds/oval/" + name)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			m, err := parseOVAL(f, "noble")
			if err != nil {
				t.Fatal(err)
			}
			r := correlate.Correlate(inventory.Inventory{}, correlate.FeedSet{OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true}, OVALModel: m})
			if len(r.Coverage) == 0 {
				t.Fatalf("expected coverage for unresolved predicate: %+v", r)
			}
		})
	}
}

// SYNTHETIC inventory exercises a kernel binary from the captured definition.
func TestOVALKernelDefinitionUncertainty(t *testing.T) {
	f, err := os.Open("../../testdata/feeds/oval/noble-cve-oval-trimmed.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := parseOVAL(f, "noble")
	if err != nil {
		t.Fatal(err)
	}
	d := m.Definitions["oval:com.ubuntu.noble:def:2021474880000000"]
	if d == nil {
		t.Fatal("kernel definition missing")
	}
	m.Definitions = map[string]*correlate.OVALDefinition{d.ID: d}
	inv := inventory.Inventory{Packages: []dpkg.ResolvedPackage{{BinaryPackage: "linux-image-6.8.0-1024-raspi", BinaryVersion: "6.8.0-1024.27", SourcePackage: "linux-raspi", SourceVersion: "6.8.0-1024.27"}}}
	r := correlate.Correlate(inv, correlate.FeedSet{OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true}, OVALModel: m})
	found := false
	for _, finding := range r.Findings {
		if finding.CVE == "CVE-2021-47488" {
			found = true
			if finding.Exposure == correlate.NotExposed {
				t.Fatalf("kernel predicate treated as clean: %+v", finding)
			}
		}
	}
	if !found && len(r.Coverage) == 0 {
		t.Fatalf("kernel definition silently omitted: %+v", r)
	}
}
