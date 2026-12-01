package feeds

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/distro"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/score"
	"github.com/jotadcc/hfai/internal/system"
)

// debianRel looks up a registry release for a provider test and fails if it is
// missing, so a registry change that drops a row is caught here.
func debianRel(t *testing.T, versionID, codename string) distro.Release {
	t.Helper()
	rel, ok := distro.Lookup("debian", versionID, codename)
	if !ok {
		t.Fatalf("registry missing debian %s (%s)", versionID, codename)
	}
	return rel
}

// debianClient wires a Client whose Debian OSV and tracker endpoints serve the
// given bodies (nil tracker body means the tracker endpoint returns an error, as
// for bullseye). The real cache + validator path is exercised.
func debianClient(t *testing.T, osvZip, trackerJSON []byte) *Client {
	t.Helper()
	c := client(t, func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(r.URL.Host, "osv") || strings.Contains(r.URL.Path, "all.zip"):
			return response(osvZip), nil
		case strings.Contains(r.URL.Host, "tracker") || strings.Contains(r.URL.Path, "json"):
			if trackerJSON == nil {
				return nil, fmt.Errorf("offline")
			}
			return response(trackerJSON), nil
		default:
			return nil, fmt.Errorf("offline")
		}
	})
	c.DebianOSVURL = "https://osv.invalid/all.zip"
	c.DebianTrackerURL = "https://tracker.invalid/data/json"
	return c
}

// TestBuildDebianBookwormPrimaries drives the Debian provider for a supported
// release: both debian-tracker and debian-osv are listed primaries and
// available, the scan is assessable, and advisories from both feeds are merged
// (§3, §4). It is not end-of-life, so no notice or floor.
func TestBuildDebianBookwormPrimaries(t *testing.T) {
	osv := debianOSVZip(t, fixture(t, "feeds/debian/dsa-5951-1.json"))
	tracker := fixture(t, "feeds/debian/tracker-bookworm.json")
	c := debianClient(t, osv, tracker)

	fs := c.BuildFeedSet(context.Background(), BuildOptions{Release: debianRel(t, "12", "bookworm")})

	names := primaryNames(fs)
	if names["debian-tracker"] == nil || names["debian-osv"] == nil {
		t.Fatalf("bookworm must list both primaries, got %v", primaryList(fs))
	}
	if !names["debian-tracker"].Available || !names["debian-osv"].Available {
		t.Fatalf("both bookworm primaries must be available: %v", primaryList(fs))
	}
	if fs.EndOfLife {
		t.Error("bookworm is supported: EndOfLife must be false")
	}
	if len(fs.Notices) != 0 {
		t.Errorf("bookworm must carry no notice: %v", fs.Notices)
	}
	if len(fs.Advisories["icu"]) == 0 {
		t.Errorf("OSV advisory not merged: %+v", fs.Advisories)
	}

	res := correlate.Correlate(inventory.Inventory{Release: system.OSRelease{VersionCodename: "bookworm"}}, fs)
	if !res.Assessable {
		t.Errorf("bookworm with both primaries available must be assessable: %+v", res.Coverage)
	}
}

// TestBuildDebianBullseyeEndOfLife is the core §6 Debian 11 case: bullseye lists
// only debian-osv (the tracker is dropped and must NOT be a primary), the scan
// is still assessable (not a coverage gap), and the result carries EndOfLife and
// the dated notice.
func TestBuildDebianBullseyeEndOfLife(t *testing.T) {
	osv := debianOSVZip(t, fixture(t, "feeds/debian/dla-4217-1.json"))
	c := debianClient(t, osv, nil) // tracker endpoint offline: bullseye has no rows
	rel := debianRel(t, "11", "bullseye")

	fs := c.BuildFeedSet(context.Background(), BuildOptions{Release: rel})

	names := primaryNames(fs)
	if names["debian-osv"] == nil || !names["debian-osv"].Available {
		t.Fatalf("bullseye must list debian-osv as an available primary: %v", primaryList(fs))
	}
	if names["debian-tracker"] != nil {
		t.Fatalf("bullseye must NOT list debian-tracker as a primary (dropped codename is not a gap): %v", primaryList(fs))
	}
	if !fs.EndOfLife {
		t.Fatal("bullseye must set EndOfLife")
	}
	wantNotice := "Unsupported release: security support ended on 2026-08-31; newer CVEs are not assessed"
	if len(fs.Notices) != 1 || fs.Notices[0] != wantNotice {
		t.Fatalf("bullseye notice = %v, want %q", fs.Notices, wantNotice)
	}

	// No Debian EOL coverage gap: an end-of-life bullseye scan is assessable.
	res := correlate.Correlate(inventory.Inventory{Release: system.OSRelease{VersionCodename: "bullseye"}}, fs)
	if !res.Assessable {
		t.Fatalf("bullseye EOL scan must be assessable (no coverage gap): %+v", res.Coverage)
	}
	for _, g := range res.Coverage {
		if g.Source == "debian-tracker" {
			t.Errorf("dropped tracker must not surface as a coverage gap: %+v", g)
		}
	}
	if !res.EndOfLife || len(res.Notices) != 1 {
		t.Errorf("EndOfLife/notice must flow to the result: eol=%v notices=%v", res.EndOfLife, res.Notices)
	}
}

// TestBuildDebianBullseyeEOLFloor ties Debian 11 to the MODERATE score floor
// (§6): a bullseye scan that computes LOW is raised to MODERATE 25 with the
// eol_floor recorded, while a HIGH or CRITICAL computation is left exactly as
// computed. The notice rides along in every case. Findings are synthetic.
func TestBuildDebianBullseyeEOLFloor(t *testing.T) {
	rel := debianRel(t, "11", "bullseye")
	base := func(findings ...correlate.Finding) correlate.Result {
		// Mirror what buildDebian produces for bullseye: assessable, EndOfLife,
		// the dated notice, and only debian-osv as a primary.
		r := correlate.Result{
			Findings: findings, Assessable: true, EndOfLife: true,
			Notices:        []string{"Unsupported release: security support ended on " + rel.EndOfStandardSupport + "; newer CVEs are not assessed"},
			PrimarySources: []string{"debian-osv"},
			Freshness:      []correlate.FeedFreshness{{Source: "debian-osv", FetchedAt: "2026-11-27T00:00:00Z"}},
		}
		return r
	}

	low := score.Score(base(dfnd("CVE-2030-1001", "low", correlate.VulnerableFixAvailable)))
	if low.Score != 25 || low.Level != score.LevelModerate || low.Explain.EOLFloor == nil {
		t.Fatalf("LOW bullseye = {score %d level %s floor %v}, want {25 MODERATE set}", low.Score, low.Level, low.Explain.EOLFloor)
	}
	if len(low.Notices) != 1 || !strings.Contains(low.Notices[0], "2026-08-31") {
		t.Errorf("LOW bullseye notice = %v", low.Notices)
	}

	high := score.Score(base(
		dfnd("CVE-2030-1002", "high", correlate.VulnerableFixAvailable),
		dfnd("CVE-2030-1003", "high", correlate.VulnerableFixAvailable),
	))
	if high.Level != score.LevelHigh || high.Explain.EOLFloor != nil {
		t.Fatalf("HIGH bullseye = {score %d level %s floor %v}, want HIGH with no floor", high.Score, high.Level, high.Explain.EOLFloor)
	}

	crit := kevFinding(dfnd("CVE-2030-1004", "critical", correlate.VulnerableNoFix))
	critRes := score.Score(base(crit))
	if critRes.Level != score.LevelCritical || critRes.Explain.EOLFloor != nil {
		t.Fatalf("CRITICAL bullseye = {score %d level %s floor %v}, want CRITICAL with no floor", critRes.Score, critRes.Level, critRes.Explain.EOLFloor)
	}
}

// dfnd builds a minimal synthetic finding for the scorer. Remediation is left
// UNKNOWN (Debian findings until host apt evidence is wired, §5.5).
func dfnd(cve, priority string, exposure correlate.ExposureState) correlate.Finding {
	return correlate.Finding{
		CVE:              cve,
		SourcePackage:    cve,
		InstalledVersion: "1.0-1",
		Priority:         priority,
		Exposure:         exposure,
		Remediation:      correlate.Remediation{Status: correlate.RemediationUnknown},
	}
}

func kevFinding(f correlate.Finding) correlate.Finding {
	yes := true
	f.KnownExploited = &yes
	f.Remediation = correlate.Remediation{Status: correlate.RemediationNoVerifiedPath}
	return f
}

func primaryList(fs correlate.FeedSet) []string {
	out := make([]string, 0, len(fs.Primary))
	for _, p := range fs.Primary {
		out = append(out, p.Name)
	}
	return out
}

func primaryNames(fs correlate.FeedSet) map[string]*correlate.SourceStatus {
	out := map[string]*correlate.SourceStatus{}
	for i := range fs.Primary {
		st := fs.Primary[i].Status
		out[fs.Primary[i].Name] = &st
	}
	return out
}

// TestBuildDebianOSVOutageIsCoverageGap confirms a real feed outage is still a
// gap even for an end-of-life release: when the only bullseye primary
// (debian-osv) is unavailable with no cache, the scan is not assessable (§3/§6).
func TestBuildDebianOSVOutageIsCoverageGap(t *testing.T) {
	c := client(t, func(r *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("offline")
	})
	c.DebianOSVURL = "https://osv.invalid/all.zip"
	c.DebianTrackerURL = "https://tracker.invalid/data/json"

	fs := c.BuildFeedSet(context.Background(), BuildOptions{Release: debianRel(t, "11", "bullseye")})
	names := primaryNames(fs)
	if names["debian-osv"] == nil || names["debian-osv"].Available {
		t.Fatalf("osv outage must leave debian-osv unavailable: %v", primaryList(fs))
	}
	res := correlate.Correlate(inventory.Inventory{Release: system.OSRelease{VersionCodename: "bullseye"}}, fs)
	if res.Assessable || len(res.Coverage) == 0 {
		t.Fatalf("osv outage must be a coverage gap (not assessable): %+v", res)
	}
}

// TestBuildDebianTrackerMissingCodenameIsGap confirms §3: a bookworm scan whose
// tracker document has no bookworm rows is an unavailable primary (validator
// rejects it), not "no CVEs", so the scan is not assessable.
func TestBuildDebianTrackerMissingCodenameIsGap(t *testing.T) {
	osv := debianOSVZip(t, fixture(t, "feeds/debian/dsa-5951-1.json"))
	// A tracker document with only a trixie row: no bookworm key at all.
	trackerNoBookworm := []byte(`{"pkg-x": {"CVE-2030-7777": {"releases": {"trixie": {"status": "open", "urgency": "high"}}}}}`)
	c := debianClient(t, osv, trackerNoBookworm)

	fs := c.BuildFeedSet(context.Background(), BuildOptions{Release: debianRel(t, "12", "bookworm")})
	names := primaryNames(fs)
	if names["debian-tracker"] == nil || names["debian-tracker"].Available {
		t.Fatalf("tracker without bookworm rows must be an unavailable primary: %v", primaryList(fs))
	}
	res := correlate.Correlate(inventory.Inventory{Release: system.OSRelease{VersionCodename: "bookworm"}}, fs)
	if res.Assessable {
		t.Fatalf("missing-codename tracker must leave the scan not assessable: %+v", res.Coverage)
	}
}

// Synthetic malformed entry follows a real matching record in each archive.
func TestDebianOSVCorruptDownloadFallback(t *testing.T) {
	good := debianOSVZip(t, fixture(t, "feeds/debian/dla-4217-1.json"))
	corrupt := debianOSVZip(t, fixture(t, "feeds/debian/dla-4217-1.json"), []byte(`{"affected":`))
	for _, cached := range []bool{true, false} {
		t.Run(fmt.Sprintf("cached=%t", cached), func(t *testing.T) {
			body := corrupt
			if cached {
				body = good
			}
			c := client(t, func(r *http.Request) (*http.Response, error) { return response(body), nil })
			c.DebianOSVURL = "https://osv.invalid/all.zip"
			rel := debianRel(t, "11", "bullseye")
			if cached {
				fs := c.BuildFeedSet(context.Background(), BuildOptions{Release: rel})
				if !primaryNames(fs)["debian-osv"].Available {
					t.Fatal("initial archive unavailable")
				}
				// Replace the response while retaining the same cache.
				body = corrupt
			}
			fs := c.BuildFeedSet(context.Background(), BuildOptions{Release: rel})
			status := primaryNames(fs)["debian-osv"]
			res := correlate.Correlate(inventory.Inventory{Release: system.OSRelease{VersionCodename: "bullseye"}}, fs)
			if status == nil || status.Available != cached || res.Assessable != cached {
				t.Fatalf("cached=%t status=%+v assessable=%t coverage=%+v", cached, status, res.Assessable, res.Coverage)
			}
			if cached && (status.Reason == "" || len(fs.Advisories) == 0) {
				t.Fatalf("cached archive not used: status=%+v advisories=%v", status, fs.Advisories)
			}
			if !cached && len(res.Coverage) == 0 {
				t.Fatal("missing coverage gap")
			}
		})
	}
}
