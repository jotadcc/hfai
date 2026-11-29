package feeds

import (
	"archive/tar"
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/ulikunitz/xz"
)

// TestBuildFeedSetUsesCachedDataWithinStaleWindow exercises the BLOCKER fix:
// BuildFeedSet must keep using cached/LKG advisories when a refresh fails but
// the cache is still within the permitted staleness window, not discard them
// just because FetchOSVReport/FetchOVAL returned a non-nil refresh error.
func TestBuildFeedSetUsesCachedDataWithinStaleWindow(t *testing.T) {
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

	fs := c.BuildFeedSet(ctx, BuildOptions{Codename: "noble"})
	if !fs.OSV.Available || fs.OSV.Reason == "" {
		t.Fatalf("expected stale-but-usable OSV with a recorded refresh reason: %+v", fs.OSV)
	}
	if !fs.OVAL.Available || fs.OVAL.Reason == "" {
		t.Fatalf("expected stale-but-usable OVAL with a recorded refresh reason: %+v", fs.OVAL)
	}
	if len(fs.Advisories) == 0 {
		t.Fatalf("expected advisories retained from cache, got none: %+v", fs)
	}
	if fs.OVALModel == nil || len(fs.OVALModel.Definitions) == 0 {
		t.Fatalf("expected OVAL model retained from cache: %+v", fs.OVALModel)
	}
}

// TestBuildFeedSetUnavailableBeyondStaleWindow covers the other side: once
// the cache is older than the 14-day staleness window, BuildFeedSet must
// mark the source unavailable, and Correlate must then surface a
// CoverageGap rather than scoring clean.
func TestBuildFeedSetUnavailableBeyondStaleWindow(t *testing.T) {
	c, now, fail := cachedClient(t)
	ctx := context.Background()
	if _, _, _, err := c.FetchOSVReport(ctx, "noble"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.FetchOVAL(ctx, "noble"); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(15 * 24 * time.Hour)
	*fail = true

	fs := c.BuildFeedSet(ctx, BuildOptions{Codename: "noble"})
	if fs.OSV.Available || fs.OVAL.Available {
		t.Fatalf("expected both sources unavailable beyond the staleness window: osv=%+v oval=%+v", fs.OSV, fs.OVAL)
	}

	res := correlate.Correlate(inventory.Inventory{}, fs)
	if res.Assessable || len(res.Coverage) == 0 {
		t.Fatalf("expected a CoverageGap for the unavailable sources: %+v", res)
	}
}

// TestBuildFeedSetSurfacesMalformedOSVCoverageGap covers the second BLOCKER
// fix: BuildFeedSet must switch to FetchOSVReport and append its
// OSVParseReport.Coverage into FeedSet.Coverage, so a malformed
// target-ecosystem OSV record is not silently dropped.
func TestBuildFeedSetSurfacesMalformedOSVCoverageGap(t *testing.T) {
	osv := malformedOSVArchive(t)
	oval := fixture(t, "feeds/oval/com.ubuntu.noble.cve.oval-excerpt-CVE-2024-11003.xml.bz2")
	c := client(t, func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "osv") {
			return response(osv), nil
		}
		return response(oval), nil
	})
	c.OSVURL = "https://synthetic.invalid/osv"
	c.OVALBaseURL = "https://synthetic.invalid"

	fs := c.BuildFeedSet(context.Background(), BuildOptions{Codename: "noble"})
	if len(fs.Coverage) == 0 {
		t.Fatalf("expected a coverage gap for the malformed target-ecosystem record: %+v", fs)
	}
}

// malformedOSVArchive builds an OSV tar.xz with one well-formed record and
// one SYNTHETIC malformed record naming a target-ecosystem package, so
// coverage-gap propagation can be exercised through BuildFeedSet.
func malformedOSVArchive(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	x, err := xz.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	w := tar.NewWriter(x)
	good := fixture(t, "stage0/ubuntu-usn-osv/USN-9151-1.json")
	if err := w.WriteHeader(&tar.Header{Name: "record.json", Mode: 0600, Size: int64(len(good))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(good); err != nil {
		t.Fatal(err)
	}
	bad := []byte(`{"affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"sample"}`)
	if err := w.WriteHeader(&tar.Header{Name: "malformed.json", Mode: 0600, Size: int64(len(bad))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(bad); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := x.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestBuildFeedSetEmptyOSVIsUnavailable: an OSV archive that parses but holds
// no record for the target release (SYNTHETIC: a single "{}" document) must
// not count as complete primary coverage.
func TestBuildFeedSetEmptyOSVIsUnavailable(t *testing.T) {
	osv := osvArchive(t, map[string][]byte{"empty.json": []byte(`{}`)})
	oval := fixture(t, "feeds/oval/com.ubuntu.noble.cve.oval-excerpt-CVE-2024-11003.xml.bz2")
	c := client(t, func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "osv") {
			return response(osv), nil
		}
		return response(oval), nil
	})
	c.OSVURL = "https://synthetic.invalid/osv"
	c.OVALBaseURL = "https://synthetic.invalid"

	fs := c.BuildFeedSet(context.Background(), BuildOptions{Codename: "noble"})
	if fs.OSV.Available {
		t.Fatalf("empty OSV archive must be unavailable: %+v", fs.OSV)
	}
	if !fs.OVAL.Available {
		t.Fatalf("OVAL excerpt should stay available: %+v", fs.OVAL)
	}
	res := correlate.Correlate(inventory.Inventory{}, fs)
	if res.Assessable || len(res.Coverage) == 0 {
		t.Fatalf("empty OSV must leave a coverage gap: %+v", res)
	}
}

// TestOVALUsableRejectsEmptyDocument: SYNTHETIC empty OVAL documents.
func TestOVALUsableRejectsEmptyDocument(t *testing.T) {
	for _, doc := range []string{
		`<oval_definitions/>`,
		`<oval_definitions><definitions><definition id="d" class="inventory"/></definitions></oval_definitions>`,
	} {
		m, err := parseOVAL(strings.NewReader(doc), "noble")
		if err != nil {
			t.Fatal(err)
		}
		if ovalUsable(m) == nil {
			t.Errorf("document without vulnerability definitions accepted: %s", doc)
		}
	}
}

// TestOVALStreamUsableMatchesOvalUsable: the cheap streaming Validate hook must
// make the same usable/not-usable decision as the full-parse ovalUsable, so
// swapping it in does not change which blobs the cache accepts.
func TestOVALStreamUsableMatchesOvalUsable(t *testing.T) {
	cases := []struct {
		doc    string
		usable bool
	}{
		{`<oval_definitions/>`, false},
		{`<oval_definitions><definitions><definition id="d" class="inventory"/></definitions></oval_definitions>`, false},
		{`<oval_definitions><definitions><definition id="d" class="vulnerability"/></definitions></oval_definitions>`, true},
		{`<oval_definitions><definitions><definition id="i" class="inventory"/><definition id="v" class="vulnerability"/></definitions></oval_definitions>`, true},
	}
	for _, tc := range cases {
		m, err := parseOVAL(strings.NewReader(tc.doc), "noble")
		if err != nil {
			t.Fatal(err)
		}
		full := ovalUsable(m) == nil
		stream := ovalStreamUsable(strings.NewReader(tc.doc)) == nil
		if full != tc.usable || stream != tc.usable {
			t.Errorf("doc %q: want usable=%v, ovalUsable=%v ovalStreamUsable=%v", tc.doc, tc.usable, full, stream)
		}
	}
}

func osvArchive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	x, err := xz.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	w := tar.NewWriter(x)
	for name, data := range files {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := x.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
