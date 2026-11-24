package feeds

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/score"
	"github.com/jotadcc/hfai/internal/system"
	"github.com/ulikunitz/xz"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func fixture(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../../testdata", path))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func client(t *testing.T, f roundTrip) *Client {
	t.Helper()
	c, err := cache.New(cache.Config{Root: t.TempDir(), HTTPClient: &http.Client{Transport: f}, MaxRetries: 1, Sleep: func(time.Duration) {}})
	if err != nil {
		t.Fatal(err)
	}
	return NewClient(c)
}
func response(b []byte) *http.Response {
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(b))}
}
func archive(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	x, err := xz.NewWriter(&b)
	if err != nil {
		t.Fatal(err)
	}
	w := tar.NewWriter(x)
	data := fixture(t, "stage0/ubuntu-usn-osv/USN-9151-1.json")
	if err = w.WriteHeader(&tar.Header{Name: "record.json", Mode: 0600, Size: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if err = x.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
func TestPrimaryFixturesAndOfflineFallback(t *testing.T) {
	osv := archive(t)
	oval := fixture(t, "feeds/oval/com.ubuntu.noble.cve.oval-excerpt-CVE-2024-11003.xml.bz2")
	if _, err := ParseOVALBzip2(bytes.NewReader(oval), "noble"); err != nil {
		t.Fatalf("parse OVAL: %v", err)
	}
	fail := false
	c := client(t, func(r *http.Request) (*http.Response, error) {
		if fail {
			return nil, fmt.Errorf("offline")
		}
		if strings.Contains(r.URL.Path, "osv") {
			return response(osv), nil
		}
		return response(oval), nil
	})
	c.OSVURL = "https://synthetic.invalid/osv"
	c.OVALBaseURL = "https://synthetic.invalid"
	for i := 0; i < 2; i++ {
		a, _, f, e := c.FetchOSVReport(context.Background(), "noble")
		if !f.Available || len(a) == 0 || (i == 0 && e != nil) || (i == 1 && e == nil) {
			t.Fatalf("OSV: %v %+v %v", len(a), f, e)
		}
		fail = true
	}
}
func TestTrackerPaginationAndFailure(t *testing.T) {
	calls := 0
	broken := false
	c := client(t, func(r *http.Request) (*http.Response, error) {
		calls++
		if broken {
			return response([]byte(`{}`)), nil
		}
		offset := r.URL.Query().Get("offset")
		return response(fixture(t, "feeds/cve-tracker/cves-xz-utils-limit3-offset"+offset+".json")), nil
	})
	c.TrackerBaseURL = "https://synthetic.invalid"
	ids, err := c.listPackageCVEs(context.Background(), "xz-utils", 3)
	if err != nil || len(ids) != 7 || calls != 3 {
		t.Fatalf("%v %d %v", ids, calls, err)
	}
	broken = true
	if _, err = c.listPackageCVEs(context.Background(), "other", 3); err == nil {
		t.Fatal("unrecognized response accepted")
	}
}
func TestOtherFixtures(t *testing.T) {
	p, e := parseLaunchpadPage(bytes.NewReader(fixture(t, "feeds/launchpad/getPublishedSources-xz-utils-noble.json")))
	if e != nil || len(p.Entries) == 0 {
		t.Fatalf("launchpad: %v", e)
	}
	k, e := ParseKEV(bytes.NewReader(fixture(t, "stage0/cisa-kev/kev-sample.json")))
	if e != nil || len(k) == 0 {
		t.Fatalf("KEV: %v", e)
	}
	n, e := ParseNVD(bytes.NewReader(fixture(t, "stage0/nvd/CVE-2024-3094.json")))
	if e != nil || len(n) == 0 {
		t.Fatalf("NVD: %v", e)
	}
}

// TestBetaF4TrackerIgnoredCrossCheck consumes the two beta F4 CVE Tracker
// fixtures (testdata/feeds/cve-tracker/beta), confirms each yields a noble
// `ignored` cross-check advisory, and drives the full cross-check → correlate
// → score path: with the tracker enabled the OSV `needed` reading is overruled
// to IGNORED_NO_FIX, and for the CISA-KEV mozjs115 case the KEV floor lifts the
// score to 85 / CRITICAL (docs/beta/amd64-2026-11-20.md §F4, rows 1 and 12).
func TestBetaF4TrackerIgnoredCrossCheck(t *testing.T) {
	for _, tc := range []struct {
		fixture string
		cve     string
		pkg     string
		binary  string
		version string
		kev     bool
	}{
		{"feeds/cve-tracker/beta/CVE-2024-9680.json", "CVE-2024-9680", "mozjs115", "libmozjs-115-0t64", "115.10.0-1", true},
		{"feeds/cve-tracker/beta/CVE-2018-1000021.json", "CVE-2018-1000021", "git", "git", "2.43.0-1ubuntu7.4", false},
	} {
		t.Run(tc.pkg, func(t *testing.T) {
			cve, err := parseTrackerCVE(bytes.NewReader(fixture(t, tc.fixture)))
			if err != nil {
				t.Fatalf("parse tracker fixture: %v", err)
			}
			adv := advisoriesFromTrackerCVE(cve, tc.pkg, "noble")
			if len(adv) != 1 || adv[0].Status != "ignored" || adv[0].Source != "cve-tracker" || adv[0].CVE != tc.cve {
				t.Fatalf("cross-check advisory = %+v, want one noble ignored cve-tracker row for %s", adv, tc.cve)
			}

			// Tracker cross-check enabled: OSV `needed` plus the tracker's
			// `ignored` for the same (CVE, source package) must resolve to
			// IGNORED_NO_FIX, never VULNERABLE_NO_FIX.
			kev := map[string]bool{}
			if tc.kev {
				kev[tc.cve] = true
			}
			fs := correlate.FeedSet{
				OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true},
				KEV: kev,
				Freshness: []correlate.FeedFreshness{
					{Source: "osv", FetchedAt: "2026-11-20T00:00:00Z"}, {Source: "oval", FetchedAt: "2026-11-20T00:00:00Z"},
				},
				Advisories: map[string][]correlate.Advisory{
					tc.pkg: append([]correlate.Advisory{
						{CVE: tc.cve, SourcePackage: tc.pkg, Status: "needed", Source: "osv"},
					}, adv...),
				},
			}
			inv := inventory.Inventory{
				Release:  system.OSRelease{VersionCodename: "noble"},
				Packages: []dpkg.ResolvedPackage{{BinaryPackage: tc.binary, BinaryVersion: tc.version, SourcePackage: tc.pkg, SourceVersion: tc.version}},
			}
			res := correlate.Correlate(inv, fs)
			var found bool
			for _, f := range res.Findings {
				if f.CVE != tc.cve {
					continue
				}
				found = true
				if f.Exposure != correlate.IgnoredNoFix {
					t.Fatalf("%s exposure = %q, want IGNORED_NO_FIX", tc.cve, f.Exposure)
				}
			}
			if !found {
				t.Fatalf("no finding for %s in %+v", tc.cve, res.Findings)
			}

			// mozjs115 is a CISA-KEV, still-exposed CVE: the KEV floor applies.
			scored := score.Score(res)
			if tc.kev {
				if scored.Score != 85 || scored.Level != score.LevelCritical {
					t.Fatalf("score = %d (%s), want 85 CRITICAL from the KEV floor", scored.Score, scored.Level)
				}
				if scored.Explain.KEVFloor == nil || scored.Explain.KEVFloor.Exposure != string(correlate.IgnoredNoFix) {
					t.Fatalf("KEV floor not recorded for the IGNORED_NO_FIX finding: %+v", scored.Explain.KEVFloor)
				}
			}
		})
	}
}

func TestTrackerGuidanceDocumented(t *testing.T) {
	if !strings.Contains(trackerProductionGuidance, "not intended for production or automated use") {
		t.Fatal("guidance missing")
	}
	if defaultTrackerLimit != 100 {
		t.Fatal("review tracker call volume")
	}
}
