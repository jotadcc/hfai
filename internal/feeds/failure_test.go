package feeds

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
)

// denylist mirrors the profanity/insult denylist already used by
// internal/render and internal/score tests.
var denylist = []string{"f#ck", "f*ck", "fuck", "fck", "sh*t", "sh#t", "shit", "crap", "damn", "bitch", "asshole", "idiot", "stupid", "dumb", "screwed"}

func assertClean(t *testing.T, s string) {
	t.Helper()
	low := strings.ToLower(s)
	for _, bad := range []string{"panic", "goroutine ", "runtime error", "0x"} {
		if strings.Contains(low, bad) {
			t.Errorf("output looks like a crash dump (%q):\n%s", bad, s)
		}
	}
	for _, bad := range denylist {
		if strings.Contains(low, bad) {
			t.Errorf("output contains denylisted %q:\n%s", bad, s)
		}
	}
}

// downServer500 always fails every request a Client might send, for the
// primary-feed-down half of a partial-outage test.
func downServer500(r *http.Request) (*http.Response, error) {
	return response500(), nil
}
func response500() *http.Response {
	return &http.Response{StatusCode: http.StatusInternalServerError, Header: make(http.Header), Body: http.NoBody}
}

// TestBuildFeedSetOSVDownOVALUp and its sibling below exercise
// docs/architecture.md's "Primary-feed coverage gaps never score clean" rule
// for each primary feed independently: with no usable cache, an unavailable
// primary feed is recorded as a CoverageGap, and the other primary feed
// staying up changes nothing about that — Correlate must still leave the scan
// Assessable=false, never scored from the covered subset alone.
func TestBuildFeedSetOSVDownOVALUp(t *testing.T) {
	oval := fixture(t, "feeds/oval/com.ubuntu.noble.cve.oval-excerpt-CVE-2024-11003.xml.bz2")
	c := client(t, func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "osv") {
			return response500(), nil
		}
		return response(oval), nil
	})
	c.OSVURL = "https://synthetic.invalid/osv"
	c.OVALBaseURL = "https://synthetic.invalid"

	fs := c.BuildFeedSet(context.Background(), BuildOptions{Codename: "noble"})
	if fs.OSV.Available {
		t.Fatalf("expected OSV unavailable: %+v", fs.OSV)
	}
	if fs.OSV.Reason == "" {
		t.Fatalf("expected a reason recorded for the unavailable OSV source: %+v", fs.OSV)
	}
	if !fs.OVAL.Available {
		t.Fatalf("OVAL must stay available while only OSV is down: %+v", fs.OVAL)
	}
	assertClean(t, fs.OSV.Reason)

	res := correlate.Correlate(inventory.Inventory{}, fs)
	if res.Assessable {
		t.Fatalf("a down primary feed must never leave the scan Assessable: %+v", res)
	}
	var gotOSVGap bool
	for _, g := range res.Coverage {
		if g.Source == "osv" {
			gotOSVGap = true
		}
	}
	if !gotOSVGap {
		t.Fatalf("expected an osv CoverageGap: %+v", res.Coverage)
	}
}

func TestBuildFeedSetOVALDownOSVUp(t *testing.T) {
	osv := archive(t)
	c := client(t, func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "osv") {
			return response(osv), nil
		}
		return response500(), nil
	})
	c.OSVURL = "https://synthetic.invalid/osv"
	c.OVALBaseURL = "https://synthetic.invalid"

	fs := c.BuildFeedSet(context.Background(), BuildOptions{Codename: "noble"})
	if !fs.OSV.Available {
		t.Fatalf("OSV must stay available while only OVAL is down: %+v", fs.OSV)
	}
	if fs.OVAL.Available {
		t.Fatalf("expected OVAL unavailable: %+v", fs.OVAL)
	}
	if fs.OVAL.Reason == "" {
		t.Fatalf("expected a reason recorded for the unavailable OVAL source: %+v", fs.OVAL)
	}
	assertClean(t, fs.OVAL.Reason)

	res := correlate.Correlate(inventory.Inventory{}, fs)
	if res.Assessable {
		t.Fatalf("a down primary feed must never leave the scan Assessable: %+v", res)
	}
	var gotOVALGap bool
	for _, g := range res.Coverage {
		if g.Source == "oval" {
			gotOVALGap = true
		}
	}
	if !gotOVALGap {
		t.Fatalf("expected an oval CoverageGap: %+v", res.Coverage)
	}
}

// TestBuildFeedSetEnrichmentSourcesFailSoft confirms the opposite half of the
// documented rule: KEV, NVD, Launchpad and the CVE Tracker cross-check are
// enrichment/cross-check/remediation sources, never exposure sources, so each
// one being completely down must leave the scan Assessable (given both
// primary feeds are up) instead of aborting it. Each subtest downs exactly
// one enrichment source and leaves the others untouched.
func TestBuildFeedSetEnrichmentSourcesFailSoft(t *testing.T) {
	osv := archive(t)
	oval := fixture(t, "feeds/oval/com.ubuntu.noble.cve.oval-excerpt-CVE-2024-11003.xml.bz2")
	primary := func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "osv") {
			return response(osv), nil
		}
		if strings.Contains(r.URL.Path, "oval") {
			return response(oval), nil
		}
		return nil, nil // handled by each subtest's wrapper
	}

	t.Run("KEV down", func(t *testing.T) {
		c := client(t, func(r *http.Request) (*http.Response, error) {
			if resp, err := primary(r); resp != nil || err != nil {
				return resp, err
			}
			return response500(), nil // KEV
		})
		c.OSVURL, c.OVALBaseURL, c.KEVURL = "https://synthetic.invalid/osv", "https://synthetic.invalid", "https://synthetic.invalid/kev"
		fs := c.BuildFeedSet(context.Background(), BuildOptions{Codename: "noble", EnableKEV: true})
		if !fs.OSV.Available || !fs.OVAL.Available {
			t.Fatalf("primary feeds must stay available: osv=%+v oval=%+v", fs.OSV, fs.OVAL)
		}
		if fs.KEV != nil {
			t.Fatalf("a down KEV source must leave KEV nil (not checked), got %+v", fs.KEV)
		}
		assertPrimaryFeedsIntact(t, fs)
	})

	t.Run("NVD down", func(t *testing.T) {
		c := client(t, func(r *http.Request) (*http.Response, error) {
			if resp, err := primary(r); resp != nil || err != nil {
				return resp, err
			}
			return response500(), nil // NVD
		})
		c.OSVURL, c.OVALBaseURL, c.NVDBaseURL = "https://synthetic.invalid/osv", "https://synthetic.invalid", "https://synthetic.invalid/nvd"
		fs := c.BuildFeedSet(context.Background(), BuildOptions{Codename: "noble", NVDCVEs: []string{"CVE-2024-11003"}})
		if !fs.OSV.Available || !fs.OVAL.Available {
			t.Fatalf("primary feeds must stay available: osv=%+v oval=%+v", fs.OSV, fs.OVAL)
		}
		if fs.NVD != nil {
			t.Fatalf("a down NVD source must leave NVD nil, got %+v", fs.NVD)
		}
		assertPrimaryFeedsIntact(t, fs)
	})

	t.Run("Launchpad down", func(t *testing.T) {
		c := client(t, func(r *http.Request) (*http.Response, error) {
			if resp, err := primary(r); resp != nil || err != nil {
				return resp, err
			}
			return response500(), nil // Launchpad
		})
		c.OSVURL, c.OVALBaseURL, c.LaunchpadBaseURL = "https://synthetic.invalid/osv", "https://synthetic.invalid", "https://synthetic.invalid/lp"
		fs := c.BuildFeedSet(context.Background(), BuildOptions{Codename: "noble", EnableLaunchpad: true, Packages: []string{"sample"}})
		if !fs.OSV.Available || !fs.OVAL.Available {
			t.Fatalf("primary feeds must stay available: osv=%+v oval=%+v", fs.OSV, fs.OVAL)
		}
		if _, ok := fs.Remediation["sample"]; ok {
			t.Fatalf("a down Launchpad check must leave no remediation entry, got %+v", fs.Remediation)
		}
		assertPrimaryFeedsIntact(t, fs)
	})

	t.Run("CVE Tracker cross-check down", func(t *testing.T) {
		c := client(t, func(r *http.Request) (*http.Response, error) {
			if resp, err := primary(r); resp != nil || err != nil {
				return resp, err
			}
			return response500(), nil // tracker
		})
		c.OSVURL, c.OVALBaseURL, c.TrackerBaseURL = "https://synthetic.invalid/osv", "https://synthetic.invalid", "https://synthetic.invalid/tracker"
		fs := c.BuildFeedSet(context.Background(), BuildOptions{Codename: "noble", EnableTrackerCrossCheck: true, Packages: []string{"mozjs115", "sample"}})
		if !fs.OSV.Available || !fs.OVAL.Available {
			t.Fatalf("primary feeds must stay available: osv=%+v oval=%+v", fs.OSV, fs.OVAL)
		}
		for pkg, adv := range fs.Advisories {
			for _, a := range adv {
				if a.Source == "cve-tracker" {
					t.Fatalf("a down tracker must add no cve-tracker advisory, got one for %s: %+v", pkg, a)
				}
			}
		}
		assertPrimaryFeedsIntact(t, fs)
	})
}

// assertPrimaryFeedsIntact confirms that a down enrichment/cross-check/
// remediation source left no mark on the primary-feed contract BuildFeedSet
// hands to Correlate: both primary feeds available and no coverage gap of
// its own (docs/architecture.md: enrichment outages are fail-soft and never
// block assessability).
func assertPrimaryFeedsIntact(t *testing.T, fs correlate.FeedSet) {
	t.Helper()
	if !fs.OSV.Available || !fs.OVAL.Available {
		t.Fatalf("a down enrichment/cross-check source must never affect primary feed availability: osv=%+v oval=%+v", fs.OSV, fs.OVAL)
	}
	if len(fs.Coverage) != 0 {
		t.Fatalf("a down enrichment/cross-check source must add no coverage gap: %+v", fs.Coverage)
	}
}

// TestFetchOSVReportInvalidBodyNeverPanics and TestFetchOVALInvalidBodyNeverPanics
// confirm a server that returns 200 with a body that is not a valid feed
// document (garbage bytes) is treated as unavailable rather than panicking the
// parser, with no usable cache to fall back to.
func TestFetchOSVReportInvalidBodyNeverPanics(t *testing.T) {
	c := client(t, func(r *http.Request) (*http.Response, error) {
		return response([]byte("not a tar.xz archive at all, just garbage \x00\x01\x02")), nil
	})
	c.OSVURL = "https://synthetic.invalid/osv"
	_, _, fr, err := c.FetchOSVReport(context.Background(), "noble")
	if err == nil || fr.Available {
		t.Fatalf("expected an unavailable result for an invalid OSV body: %+v %v", fr, err)
	}
	assertClean(t, err.Error())
}

func TestFetchOVALInvalidBodyNeverPanics(t *testing.T) {
	c := client(t, func(r *http.Request) (*http.Response, error) {
		return response([]byte("not bzip2 data, just garbage \x00\x01\x02")), nil
	})
	c.OVALBaseURL = "https://synthetic.invalid"
	_, fr, err := c.FetchOVAL(context.Background(), "noble")
	if err == nil || fr.Available {
		t.Fatalf("expected an unavailable result for an invalid OVAL body: %+v %v", fr, err)
	}
	assertClean(t, err.Error())
}

// TestFetchKEVInvalidBodyNeverPanics and TestFetchNVDInvalidBodyNeverPanics
// cover the same invalid-body shape for the two CVE-keyed enrichment fetchers.
func TestFetchKEVInvalidBodyNeverPanics(t *testing.T) {
	c := client(t, func(r *http.Request) (*http.Response, error) {
		return response([]byte("{not valid json")), nil
	})
	c.KEVURL = "https://synthetic.invalid/kev"
	_, _, err := c.FetchKEV(context.Background())
	if err == nil {
		t.Fatal("expected an error for an invalid KEV body")
	}
	assertClean(t, err.Error())
}

func TestFetchNVDInvalidBodyNeverPanics(t *testing.T) {
	c := client(t, func(r *http.Request) (*http.Response, error) {
		return response([]byte("{not valid json")), nil
	})
	c.NVDBaseURL = "https://synthetic.invalid/nvd"
	_, _, err := c.FetchNVD(context.Background(), "CVE-2024-11003")
	if err == nil {
		t.Fatal("expected an error for an invalid NVD body")
	}
	assertClean(t, err.Error())
}

// TestBuildFeedSetTotalOutageNeverPanics drives BuildFeedSet with every
// source down at once (primary, enrichment, cross-check, remediation) and no
// cache: it must come back with everything unavailable/empty and no panic,
// matching docs/architecture.md's "Total failure" case one layer below
// cmd/hfai.
func TestBuildFeedSetTotalOutageNeverPanics(t *testing.T) {
	c := client(t, downServer500)
	c.OSVURL = "https://synthetic.invalid/osv"
	c.OVALBaseURL = "https://synthetic.invalid"
	c.KEVURL = "https://synthetic.invalid/kev"
	c.TrackerBaseURL = "https://synthetic.invalid"
	c.LaunchpadBaseURL = "https://synthetic.invalid"

	fs := c.BuildFeedSet(context.Background(), BuildOptions{
		Codename: "noble", EnableKEV: true, EnableLaunchpad: true, EnableTrackerCrossCheck: true,
		Packages: []string{"sample"}, NVDCVEs: []string{"CVE-2024-11003"},
	})
	if fs.OSV.Available || fs.OVAL.Available {
		t.Fatalf("expected both primary feeds unavailable: osv=%+v oval=%+v", fs.OSV, fs.OVAL)
	}
	if fs.KEV != nil || fs.NVD != nil {
		t.Fatalf("expected KEV/NVD to stay unset: kev=%+v nvd=%+v", fs.KEV, fs.NVD)
	}
	if len(fs.Remediation) != 0 {
		t.Fatalf("expected no remediation evidence gathered: %+v", fs.Remediation)
	}

	res := correlate.Correlate(inventory.Inventory{
		Packages: []dpkg.ResolvedPackage{{BinaryPackage: "sample", BinaryVersion: "1.0", SourcePackage: "sample", SourceVersion: "1.0"}},
	}, fs)
	if res.Assessable {
		t.Fatalf("a total feed outage must never be Assessable: %+v", res)
	}
	if len(res.Coverage) == 0 {
		t.Fatal("expected coverage gaps recorded for the total outage")
	}
}
