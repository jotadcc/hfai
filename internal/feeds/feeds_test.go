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
	return osvArchiveOf(t, fixture(t, "stage0/ubuntu-usn-osv/USN-9151-1.json"))
}

// osvArchiveOf wraps one OSV record document as the tar.xz bulk archive
// FetchOSVReport consumes, so a test can drive BuildFeedSet from a synthetic
// record without a live network.
func osvArchiveOf(t *testing.T, record []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	x, err := xz.NewWriter(&b)
	if err != nil {
		t.Fatal(err)
	}
	w := tar.NewWriter(x)
	if err = w.WriteHeader(&tar.Header{Name: "record.json", Mode: 0600, Size: int64(len(record))}); err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(record); err != nil {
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

// osvF4Record is a synthetic OSV bulk record (labelled synthetic) with two
// noble source packages: mozjs115 carries no fixed event (primary-feed
// `needed`) and git carries one (primary-feed `released`). It lets the
// BuildFeedSet cross-check scope be exercised end to end without a network.
const osvF4Record = `{
  "schema_version": "1.7.0",
  "id": "USN-SYNTHETIC-F4-1",
  "published": "2024-10-09T00:00:00Z",
  "affected": [
    {
      "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "mozjs115", "purl": "pkg:deb/ubuntu/mozjs115@115.10.0-1?arch=source&distro=noble"},
      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
      "ecosystem_specific": {"availability": "No subscription required"},
      "database_specific": {"cves_map": {"ecosystem": "Ubuntu:24.04:LTS", "cves": [{"id": "CVE-2024-9680", "severity": [{"type": "Ubuntu", "score": "critical"}]}]}}
    },
    {
      "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "git", "purl": "pkg:deb/ubuntu/git@2.43.0-1ubuntu7.4?arch=source&distro=noble"},
      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:2.43.0-1ubuntu7.4"}]}],
      "ecosystem_specific": {"availability": "No subscription required"},
      "database_specific": {"cves_map": {"ecosystem": "Ubuntu:24.04:LTS", "cves": [{"id": "CVE-2018-1000021", "severity": [{"type": "Ubuntu", "score": "low"}]}]}}
    }
  ]
}`

// TestBuildFeedSetCrossCheckScope drives the real BuildFeedSet cross-check with
// EnableTrackerCrossCheck true from fixtures only. It proves both the F4
// cross-check scope — a primary-feed `needed` package (mozjs115) is
// cross-checked while a `released`-only package (git) is not — and that the
// enabled cross-check actually surfaces the tracker's noble `ignored` advisory
// (the CVE-2024-9680 beta fixture) into FeedSet.Advisories.
func TestBuildFeedSetCrossCheckScope(t *testing.T) {
	osv := osvArchiveOf(t, []byte(osvF4Record))
	listed := map[string]int{}
	detailed := map[string]int{}
	c := client(t, func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(r.URL.Path, "/security/cves.json"):
			pkg := r.URL.Query().Get("package")
			listed[pkg]++
			if pkg == "mozjs115" {
				return response([]byte(`{"cves":[{"id":"CVE-2024-9680"}],"offset":0,"limit":100,"total_results":1}`)), nil
			}
			return response([]byte(`{"cves":[],"offset":0,"limit":100,"total_results":0}`)), nil
		case strings.Contains(r.URL.Path, "/security/cves/"):
			name := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
			id := strings.TrimSuffix(name, ".json")
			detailed[id]++
			return response(fixture(t, "feeds/cve-tracker/beta/"+id+".json")), nil
		case strings.Contains(r.URL.Path, "osv"):
			return response(osv), nil
		default:
			return nil, fmt.Errorf("offline") // OVAL unused here; OSV carries the needed/released readings
		}
	})
	c.OSVURL = "https://synthetic.invalid/osv"
	c.OVALBaseURL = "https://synthetic.invalid"
	c.TrackerBaseURL = "https://synthetic.invalid"

	fs := c.BuildFeedSet(context.Background(), BuildOptions{
		Codename:                "noble",
		EnableTrackerCrossCheck: true,
		Packages:                []string{"mozjs115", "git"},
	})

	// Scope: only the `needed` package reaches the tracker.
	if listed["mozjs115"] != 1 || detailed["CVE-2024-9680"] != 1 {
		t.Fatalf("mozjs115 (needed) not cross-checked once: listed=%v detailed=%v", listed, detailed)
	}
	if listed["git"] != 0 {
		t.Fatalf("git (released only) must not be cross-checked, got %d list calls", listed["git"])
	}

	// The enabled cross-check surfaces the tracker's noble ignored advisory.
	var trackerIgnored bool
	for _, a := range fs.Advisories["mozjs115"] {
		if a.Source == "cve-tracker" && a.CVE == "CVE-2024-9680" && a.Status == "ignored" {
			trackerIgnored = true
		}
	}
	if !trackerIgnored {
		t.Fatalf("no cve-tracker ignored advisory for mozjs115: %+v", fs.Advisories["mozjs115"])
	}
	for _, a := range fs.Advisories["git"] {
		if a.Source == "cve-tracker" {
			t.Fatalf("git must carry no cve-tracker advisory: %+v", fs.Advisories["git"])
		}
	}
}

// osvGitReleasedRecord is a synthetic OSV bulk record (labelled synthetic) with
// a single noble source package, git, carrying a fixed event (primary-feed
// `released`) and no mention of mozjs115. Paired with the OVAL fixture below it
// makes mozjs115 `needed` in OVAL only.
const osvGitReleasedRecord = `{
  "schema_version": "1.7.0",
  "id": "USN-SYNTHETIC-F4-2",
  "published": "2024-10-09T00:00:00Z",
  "affected": [
    {
      "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "git", "purl": "pkg:deb/ubuntu/git@2.43.0-1ubuntu7.4?arch=source&distro=noble"},
      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:2.43.0-1ubuntu7.4"}]}],
      "ecosystem_specific": {"availability": "No subscription required"},
      "database_specific": {"cves_map": {"ecosystem": "Ubuntu:24.04:LTS", "cves": [{"id": "CVE-2018-1000021", "severity": [{"type": "Ubuntu", "score": "low"}]}]}}
    }
  ]
}`

// TestBuildFeedSetCrossCheckScopeOVALNeeded is the OVAL-only companion to
// TestBuildFeedSetCrossCheckScope: here OSV reports mozjs115 nowhere (only git,
// `released`), and the `needed` reading for mozjs115 comes solely from the OVAL
// feed. Since OVAL is normalized to advisories only at correlation time, the
// cross-check scope must consult OVAL directly (OVALModel.NeededSourcePackages)
// so the OVAL-only `needed` package is still cross-checked, while a package that
// is `needed` in neither feed (git) is not.
func TestBuildFeedSetCrossCheckScopeOVALNeeded(t *testing.T) {
	osv := osvArchiveOf(t, []byte(osvGitReleasedRecord))
	oval := fixture(t, "feeds/oval/synthetic-f4-mozjs-needed.xml.bz2")
	listed := map[string]int{}
	detailed := map[string]int{}
	c := client(t, func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(r.URL.Path, "/security/cves.json"):
			pkg := r.URL.Query().Get("package")
			listed[pkg]++
			if pkg == "mozjs115" {
				return response([]byte(`{"cves":[{"id":"CVE-2024-9680"}],"offset":0,"limit":100,"total_results":1}`)), nil
			}
			return response([]byte(`{"cves":[],"offset":0,"limit":100,"total_results":0}`)), nil
		case strings.Contains(r.URL.Path, "/security/cves/"):
			name := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
			id := strings.TrimSuffix(name, ".json")
			detailed[id]++
			return response(fixture(t, "feeds/cve-tracker/beta/"+id+".json")), nil
		case strings.Contains(r.URL.Path, "oval"):
			return response(oval), nil
		case strings.Contains(r.URL.Path, "osv"):
			return response(osv), nil
		default:
			return nil, fmt.Errorf("offline")
		}
	})
	c.OSVURL = "https://synthetic.invalid/osv"
	c.OVALBaseURL = "https://synthetic.invalid"
	c.TrackerBaseURL = "https://synthetic.invalid"

	inv := inventory.Inventory{
		Release: system.OSRelease{VersionCodename: "noble"},
		Packages: []dpkg.ResolvedPackage{
			{BinaryPackage: "libmozjs-115-0t64", BinaryVersion: "115.10.0-1", SourcePackage: "mozjs115", SourceVersion: "115.10.0-1"},
			{BinaryPackage: "git", BinaryVersion: "1:2.43.0-1ubuntu7.3", SourcePackage: "git", SourceVersion: "1:2.43.0-1ubuntu7.3"},
		},
	}
	fs := c.BuildFeedSet(context.Background(), BuildOptions{
		Codename:                "noble",
		EnableTrackerCrossCheck: true,
		Packages:                []string{"mozjs115", "git"},
		Inventory:               inv,
	})

	// Both primary feeds must be available, so mozjs115's `needed` comes from
	// OVAL rather than from an OVAL outage.
	if !fs.OSV.Available || !fs.OVAL.Available {
		t.Fatalf("expected both primary feeds available: osv=%+v oval=%+v", fs.OSV, fs.OVAL)
	}

	// Scope: the OVAL-only `needed` package reaches the tracker exactly once.
	if listed["mozjs115"] != 1 || detailed["CVE-2024-9680"] != 1 {
		t.Fatalf("mozjs115 (OVAL-only needed) not cross-checked once: listed=%v detailed=%v", listed, detailed)
	}
	// git is `released` in OSV and absent from OVAL: not `needed` in either feed.
	if listed["git"] != 0 {
		t.Fatalf("git (released only) must not be cross-checked, got %d list calls", listed["git"])
	}

	// The enabled cross-check surfaced the tracker's noble ignored advisory.
	var trackerIgnored bool
	for _, a := range fs.Advisories["mozjs115"] {
		if a.Source == "cve-tracker" && a.CVE == "CVE-2024-9680" && a.Status == "ignored" {
			trackerIgnored = true
		}
	}
	if !trackerIgnored {
		t.Fatalf("no cve-tracker ignored advisory for mozjs115: %+v", fs.Advisories["mozjs115"])
	}
	// The OVAL advisories must not have been merged into FeedSet.Advisories here
	// (Correlate owns that): mozjs115 carries only the tracker's cross-check row.
	for _, a := range fs.Advisories["mozjs115"] {
		if a.Source == "oval" {
			t.Fatalf("OVAL advisory must not be merged into FeedSet.Advisories by BuildFeedSet: %+v", fs.Advisories["mozjs115"])
		}
	}
}

func TestTrackerGuidanceDocumented(t *testing.T) {
	if !strings.Contains(trackerProductionGuidance, "not intended for production or automated use") {
		t.Fatal("guidance missing")
	}
	// The CVE Tracker cves.json endpoint rejects limit > 20 with HTTP 422, so
	// 20 is the API maximum; listPackageCVEs paginates past it. A value above 20
	// here would make every cross-check 422 and silently fall back to a plain
	// scan.
	if defaultTrackerLimit != 20 {
		t.Fatal("defaultTrackerLimit must be 20 (the CVE Tracker API maximum); review tracker call volume")
	}
}
