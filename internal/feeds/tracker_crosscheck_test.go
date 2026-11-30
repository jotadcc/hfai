package feeds

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/score"
	"github.com/jotadcc/hfai/internal/system"
)

// statusResponse builds an HTTP response with an arbitrary status and body, so
// a test can drive the status-classified cross-check gaps (422/500/…) the live
// CVE Tracker returns. The 200-only response() helper in feeds_test.go can't.
func statusResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

// tracker422Body is the verbatim error body ubuntu.com/security/cves.json now
// returns for limit > 20, the outage F10 diagnosed. HFAI's page size is pinned
// to 20 so this is never provoked in production; the test uses it to prove a
// real 422 becomes a visible, fail-soft gap rather than a silent plain scan.
const tracker422Body = `{"errors":"{'query': {'limit': ['Must be greater than or equal to 1 and less than or equal to 20.']}}","message":"Invalid payload"}`

// osvKernelNeededRecord is a synthetic OSV bulk record (labelled synthetic)
// with two noble source packages that both carry no fixed event (primary-feed
// `needed`): the kernel source `linux` and `mozjs115`. It lets a test prove the
// cross-check scope excludes kernel sources even when they are `needed`, while
// a non-kernel `needed` package in the same scan is still cross-checked.
const osvKernelNeededRecord = `{
  "schema_version": "1.7.0",
  "id": "USN-SYNTHETIC-KERNEL-1",
  "published": "2024-10-09T00:00:00Z",
  "affected": [
    {
      "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "linux", "purl": "pkg:deb/ubuntu/linux@6.8.0-31.31?arch=source&distro=noble"},
      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
      "ecosystem_specific": {"availability": "No subscription required"},
      "database_specific": {"cves_map": {"ecosystem": "Ubuntu:24.04:LTS", "cves": [{"id": "CVE-SYNTHETIC-9001", "severity": [{"type": "Ubuntu", "score": "high"}]}]}}
    },
    {
      "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "mozjs115", "purl": "pkg:deb/ubuntu/mozjs115@115.10.0-1?arch=source&distro=noble"},
      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
      "ecosystem_specific": {"availability": "No subscription required"},
      "database_specific": {"cves_map": {"ecosystem": "Ubuntu:24.04:LTS", "cves": [{"id": "CVE-2024-9680", "severity": [{"type": "Ubuntu", "score": "critical"}]}]}}
    }
  ]
}`

// TestTrackerListUsesAPIMaxPageSize proves listPackageCVEs requests the API's
// maximum page size (limit=20, the ceiling above which cves.json returns 422)
// and paginates across a full first page and a short second page, collecting
// every id without re-reading page one. The two pages are synthetic fixtures.
func TestTrackerListUsesAPIMaxPageSize(t *testing.T) {
	var limits, offsets []string
	c := client(t, func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		limits = append(limits, q.Get("limit"))
		offsets = append(offsets, q.Get("offset"))
		return response(fixture(t, "feeds/cve-tracker/synthetic/cves-synthetic-page"+pageForOffset(q.Get("offset"))+".json")), nil
	})
	c.TrackerBaseURL = "https://synthetic.invalid"

	ids, err := c.listPackageCVEs(context.Background(), "synthetic", defaultTrackerLimit)
	if err != nil {
		t.Fatalf("listPackageCVEs: %v", err)
	}
	if len(ids) != 22 {
		t.Fatalf("collected %d ids, want 22 across both pages", len(ids))
	}
	if len(limits) != 2 || limits[0] != "20" || limits[1] != "20" {
		t.Fatalf("limit per request = %v, want two requests at limit=20", limits)
	}
	if len(offsets) != 2 || offsets[0] != "0" || offsets[1] != "20" {
		t.Fatalf("offsets = %v, want [0 20] (one full page then the short page)", offsets)
	}
}

func pageForOffset(offset string) string {
	if offset == "0" {
		return "0"
	}
	return "1"
}

// These tracker responses are synthetic and exercise incomplete list pages.
func TestTrackerIncompleteListIsVisibleGap(t *testing.T) {
	for _, tc := range []struct {
		name      string
		body      func(*testing.T) []byte
		wantCalls int
	}{
		{"repeated full page", func(t *testing.T) []byte {
			return fixture(t, "feeds/cve-tracker/synthetic/cves-synthetic-page0.json")
		}, 2},
		{"missing id", func(t *testing.T) []byte {
			return []byte(`{"cves":[{}],"offset":0,"limit":20,"total_results":1}`)
		}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			osv := osvArchiveOf(t, []byte(osvF4Record))
			oval := fixture(t, "feeds/oval/synthetic-f4-mozjs-needed.xml.bz2")
			calls := 0
			c := client(t, func(r *http.Request) (*http.Response, error) {
				switch {
				case strings.Contains(r.URL.Path, "/security/cves.json"):
					calls++
					if calls > tc.wantCalls {
						t.Fatal("unexpected extra tracker list request")
					}
					return response(tc.body(t)), nil
				case strings.Contains(r.URL.Path, "oval"):
					return response(oval), nil
				case strings.Contains(r.URL.Path, "osv"):
					return response(osv), nil
				default:
					return nil, fmt.Errorf("unexpected request: %s", r.URL.Path)
				}
			})
			c.OSVURL = "https://synthetic.invalid/osv"
			c.OVALBaseURL = "https://synthetic.invalid"
			c.TrackerBaseURL = "https://synthetic.invalid"
			fs := c.BuildFeedSet(context.Background(), BuildOptions{
				Codename: "noble", EnableTrackerCrossCheck: true, Packages: []string{"mozjs115"},
			})
			if calls != tc.wantCalls {
				t.Fatalf("list calls = %d, want %d", calls, tc.wantCalls)
			}
			for _, gap := range fs.Coverage {
				if gap.Source == "cve-tracker" {
					if !gap.Advisory || gap.Reason != "mozjs115: invalid response" {
						t.Fatalf("unexpected tracker gap: %+v", gap)
					}
					return
				}
			}
			t.Fatalf("no tracker gap: %+v", fs.Coverage)
		})
	}
}

// TestTrackerCrossCheckFailureIsVisibleGap drives the real BuildFeedSet →
// Correlate → Score path with the cross-check enabled and the CVE Tracker list
// endpoint returning the verbatim HTTP 422 F10 diagnosed. The cross-check must
// stay fail-soft: a visible advisory-only coverage gap is recorded, the scan
// still scores from OSV/OVAL, and it is NOT flipped to unavailable.
func TestTrackerCrossCheckFailureIsVisibleGap(t *testing.T) {
	osv := osvArchiveOf(t, []byte(osvF4Record))
	oval := fixture(t, "feeds/oval/synthetic-f4-mozjs-needed.xml.bz2")
	var detailCalls int
	c := client(t, func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(r.URL.Path, "/security/cves.json"):
			return statusResponse(http.StatusUnprocessableEntity, tracker422Body), nil
		case strings.Contains(r.URL.Path, "/security/cves/"):
			detailCalls++
			return response([]byte(`{}`)), nil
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
			{BinaryPackage: "git", BinaryVersion: "1:2.43.0-1ubuntu7.4", SourcePackage: "git", SourceVersion: "1:2.43.0-1ubuntu7.4"},
		},
	}
	fs := c.BuildFeedSet(context.Background(), BuildOptions{
		Codename:                "noble",
		EnableTrackerCrossCheck: true,
		Packages:                []string{"mozjs115", "git"},
		Inventory:               inv,
	})

	// A 422 on the list endpoint aborts the cross-check before any detail call.
	if detailCalls != 0 {
		t.Fatalf("detail endpoint called %d times after a list 422; expected none", detailCalls)
	}

	// The failure is recorded as a single advisory-only gap naming the package
	// and the HTTP status.
	var gap *correlate.CoverageGap
	for i := range fs.Coverage {
		if fs.Coverage[i].Source == "cve-tracker" {
			gap = &fs.Coverage[i]
		}
	}
	if gap == nil {
		t.Fatalf("no cve-tracker coverage gap recorded: %+v", fs.Coverage)
	}
	if !gap.Advisory {
		t.Fatalf("cve-tracker gap must be advisory-only (non-blocking): %+v", gap)
	}
	if !strings.Contains(gap.Reason, "mozjs115") || !strings.Contains(gap.Reason, "422") {
		t.Fatalf("gap reason = %q, want it to name mozjs115 and HTTP 422", gap.Reason)
	}

	// Both primary feeds are available, so the scan still scores.
	if !fs.OSV.Available || !fs.OVAL.Available {
		t.Fatalf("expected both primary feeds available: osv=%+v oval=%+v", fs.OSV, fs.OVAL)
	}
	res := correlate.Correlate(inv, fs)
	if !res.Assessable {
		t.Fatalf("an advisory-only cross-check gap must not make the result unassessable: %+v", res.Coverage)
	}
	if len(res.Findings) == 0 {
		t.Fatal("expected OSV/OVAL findings to survive the cross-check failure")
	}
	scored := score.Score(res)
	if scored.Unavailable {
		t.Fatal("a fail-soft cross-check gap must not make the assessment unavailable (exit 3)")
	}
	if scored.Checked == 0 {
		t.Fatal("expected scored findings from OSV/OVAL despite the cross-check failure")
	}
	// The gap is surfaced as a data-quality note, never as a blocking "Could
	// not assess" gap line.
	for _, g := range scored.Gaps {
		if strings.Contains(g, "cve-tracker") {
			t.Fatalf("advisory cross-check gap must not appear as a blocking gap: %q", g)
		}
	}
	var noted bool
	for _, n := range scored.Notes {
		if strings.Contains(n, "cross-check") && strings.Contains(n, "422") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("cross-check failure not surfaced in data-quality notes: %+v", scored.Notes)
	}
}

// TestTrackerCrossCheckGapClassification proves every failure class the live
// endpoint can return — a 5xx, a malformed 200 body, and a transport error —
// surfaces as a distinct, concise gap reason rather than being swallowed.
func TestTrackerCrossCheckGapClassification(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler roundTrip
		want    string
	}{
		{
			name: "server-error",
			handler: func(r *http.Request) (*http.Response, error) {
				return statusResponse(http.StatusInternalServerError, "upstream exploded"), nil
			},
			want: "mozjs115: HTTP 500",
		},
		{
			name: "malformed-body",
			handler: func(r *http.Request) (*http.Response, error) {
				return response([]byte(`{not valid json`)), nil
			},
			want: "mozjs115: invalid response",
		},
		{
			name: "transport-error",
			handler: func(r *http.Request) (*http.Response, error) {
				return nil, fmt.Errorf("dial tcp: connection refused")
			},
			want: "mozjs115: request failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := client(t, tc.handler)
			c.TrackerBaseURL = "https://synthetic.invalid"
			_, err := c.CrossCheckTracker(context.Background(), "mozjs115", "noble")
			if err == nil {
				t.Fatal("expected a cross-check error")
			}
			if got := trackerGapReason("mozjs115", err); got != tc.want {
				t.Fatalf("trackerGapReason = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestTrackerCrossCheckSkipsKernelSources proves the cross-check scope excludes
// kernel source packages even when they are primary-feed `needed` (they carry
// thousands of CVEs, one detail request each), while a non-kernel `needed`
// package in the same scan is still cross-checked.
func TestTrackerCrossCheckSkipsKernelSources(t *testing.T) {
	osv := osvArchiveOf(t, []byte(osvKernelNeededRecord))
	oval := fixture(t, "feeds/oval/com.ubuntu.noble.cve.oval-excerpt-CVE-2024-11003.xml.bz2")
	listed := map[string]int{}
	c := client(t, func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(r.URL.Path, "/security/cves.json"):
			listed[r.URL.Query().Get("package")]++
			return response([]byte(`{"cves":[],"offset":0,"limit":20,"total_results":0}`)), nil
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

	fs := c.BuildFeedSet(context.Background(), BuildOptions{
		Codename:                "noble",
		EnableTrackerCrossCheck: true,
		Packages:                []string{"linux", "mozjs115"},
	})

	if listed["linux"] != 0 {
		t.Fatalf("kernel source linux must never be cross-checked, got %d list calls", listed["linux"])
	}
	if listed["mozjs115"] != 1 {
		t.Fatalf("non-kernel needed package mozjs115 must be cross-checked once, got %d", listed["mozjs115"])
	}
	// A kernel source skipped as out-of-scope is not a failure: no gap is recorded.
	for _, g := range fs.Coverage {
		if g.Source == "cve-tracker" {
			t.Fatalf("skipping a kernel source must not record a cross-check gap: %+v", g)
		}
	}
}

// TestIsKernelSourcePackage pins the exported kernel-family predicate the
// cross-check scope relies on, including that linux-firmware is NOT a kernel
// source and so is never excluded on that basis.
func TestIsKernelSourcePackage(t *testing.T) {
	for _, tc := range []struct {
		src  string
		want bool
	}{
		{"linux", true},
		{"linux-signed", true},
		{"linux-signed-hwe-6.8", true},
		{"linux-meta", true},
		{"linux-meta-aws", true},
		{"linux-hwe-6.8", true},
		{"linux-aws", true},
		{"linux-aws-6.8", true},
		{"linux-firmware", false},
		{"linux-base", false},
		{"mozjs115", false},
		{"git", false},
	} {
		if got := correlate.IsKernelSourcePackage(tc.src); got != tc.want {
			t.Errorf("IsKernelSourcePackage(%q) = %v, want %v", tc.src, got, tc.want)
		}
	}
}

// TestTrackerCrossCheckDisabledMakesNoRequest proves the cross-check stays
// opt-in: with EnableTrackerCrossCheck false, no CVE Tracker request is made
// even for a primary-feed `needed` package.
func TestTrackerCrossCheckDisabledMakesNoRequest(t *testing.T) {
	osv := osvArchiveOf(t, []byte(osvF4Record))
	oval := fixture(t, "feeds/oval/com.ubuntu.noble.cve.oval-excerpt-CVE-2024-11003.xml.bz2")
	var trackerCalls int
	c := client(t, func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(r.URL.Path, "/security/cves"):
			trackerCalls++
			return response([]byte(`{"cves":[],"offset":0,"limit":20,"total_results":0}`)), nil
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

	fs := c.BuildFeedSet(context.Background(), BuildOptions{
		Codename:                "noble",
		EnableTrackerCrossCheck: false,
		Packages:                []string{"mozjs115", "git"},
	})

	if trackerCalls != 0 {
		t.Fatalf("no CVE Tracker request may be made without the flag, got %d", trackerCalls)
	}
	for _, g := range fs.Coverage {
		if g.Source == "cve-tracker" {
			t.Fatalf("no cross-check gap without the flag: %+v", g)
		}
	}
}
