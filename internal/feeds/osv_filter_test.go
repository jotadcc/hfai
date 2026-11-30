package feeds

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
	"github.com/ulikunitz/xz"
)

// osvCVERecord builds a minimal, clearly-synthetic UBUNTU-CVE OSV record for
// one source package on noble. The UBUNTU-CVE-* id with no cves_map makes
// advisoriesFromOSVReport emit exactly one advisory keyed by the package name.
func osvCVERecord(id, pkg string) []byte {
	return []byte(fmt.Sprintf(`{
  "schema_version": "1.7.0",
  "id": %q,
  "published": "2026-01-01T00:00:00Z",
  "modified": "2026-01-01T00:00:00Z",
  "affected": [
    {
      "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": %q,
        "purl": "pkg:deb/ubuntu/%s@1?arch=source&distro=noble"},
      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9-1"}]}]
    }
  ]
}`, id, pkg, pkg))
}

// betaLikeInventory is a tiny stand-in for the beta host: one ordinary package
// plus the running signed kernel image. Its source package "linux-signed"
// resolves to kernel variant "linux", whose OSV advisories are keyed under the
// unsigned source "linux" — an alias the engine looks up but which is not an
// installed source package.
func betaLikeInventory() inventory.Inventory {
	return inventory.Inventory{
		Arch: "arm64",
		Kernel: system.KernelInfo{
			Running:               "6.8.0-151-generic-64k",
			RunningBinaryPackage:  "linux-image-6.8.0-151-generic-64k",
			ResolvedSourcePackage: "linux-signed",
			ResolvedSourceVersion: "6.8.0-151.151",
		},
		Packages: []dpkg.ResolvedPackage{
			{BinaryPackage: "openssl", BinaryVersion: "3.0.2-0ubuntu1", SourcePackage: "openssl", SourceVersion: "3.0.2-0ubuntu1"},
			{BinaryPackage: "linux-image-6.8.0-151-generic-64k", BinaryVersion: "6.8.0-151.151", SourcePackage: "linux-signed", SourceVersion: "6.8.0-151.151"},
		},
	}
}

// TestParseOSVFilterRetainsWantedDropsOthers checks the streaming filter keeps
// advisories for installed source packages and kernel aliases and drops the
// rest, while leaving coverage/skipped reporting identical to the unfiltered
// parse.
func TestParseOSVFilterRetainsWantedDropsOthers(t *testing.T) {
	inv := betaLikeInventory()
	wanted := correlate.WantedAdvisoryKeys(inv)
	if !wanted["openssl"] || !wanted["linux"] || !wanted["linux-signed"] || !wanted["linux-meta"] {
		t.Fatalf("wanted set missing an expected key: %v", wanted)
	}
	if wanted["zzz-unused"] {
		t.Fatalf("a non-installed package must not be wanted: %v", wanted)
	}

	// A malformed record for a non-wanted package: its coverage gap must still be
	// recorded whether or not the package is kept.
	malformed := []byte(`{"affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"qux-unused"}`)
	files := map[string][]byte{
		"osv/cve/2026/UBUNTU-CVE-2026-0001.json": osvCVERecord("UBUNTU-CVE-2026-0001", "openssl"),
		"osv/cve/2026/UBUNTU-CVE-2026-0002.json": osvCVERecord("UBUNTU-CVE-2026-0002", "linux"),
		"osv/cve/2026/UBUNTU-CVE-2026-0003.json": osvCVERecord("UBUNTU-CVE-2026-0003", "zzz-unused"),
		"osv/cve/2026/malformed.json":            malformed,
	}
	archive := buildOSVArchive(t, files)

	keep := func(pkg string) bool { return wanted[pkg] }
	got, report, err := ParseOSVAllReportFiltered(bytes.NewReader(archive), "noble", keep)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["openssl"]; !ok {
		t.Fatalf("installed source package openssl must be retained: %v keys", keysOf(got))
	}
	if _, ok := got["linux"]; !ok {
		t.Fatalf("kernel alias linux must be retained: %v keys", keysOf(got))
	}
	if _, ok := got["zzz-unused"]; ok {
		t.Fatalf("non-installed package zzz-unused must be dropped: %v keys", keysOf(got))
	}
	if len(got) != 2 {
		t.Fatalf("exactly the two wanted packages must survive: %v", keysOf(got))
	}

	// Coverage/skipped reporting must be identical to the unfiltered parse.
	_, fullReport, err := ParseOSVAllReport(bytes.NewReader(archive), "noble")
	if err != nil {
		t.Fatal(err)
	}
	if report.Malformed != 1 || fullReport.Malformed != 1 {
		t.Fatalf("malformed count changed by filtering: filtered=%d full=%d", report.Malformed, fullReport.Malformed)
	}
	if !reflect.DeepEqual(report.Coverage, fullReport.Coverage) {
		t.Fatalf("coverage differs under filtering:\n filtered=%+v\n full=%+v", report.Coverage, fullReport.Coverage)
	}
	if !reflect.DeepEqual(report.Skipped, fullReport.Skipped) {
		t.Fatalf("skipped differs under filtering:\n filtered=%+v\n full=%+v", report.Skipped, fullReport.Skipped)
	}
}

// TestParseOSVNilKeepRetainsAll checks that a nil keep predicate reproduces the
// unfiltered behaviour exactly, so non-inventory callers are unaffected.
func TestParseOSVNilKeepRetainsAll(t *testing.T) {
	archive := buildOSVArchive(t, map[string][]byte{
		"a.json": osvCVERecord("UBUNTU-CVE-2026-0001", "openssl"),
		"b.json": osvCVERecord("UBUNTU-CVE-2026-0002", "zzz-unused"),
		"c.json": osvCVERecord("UBUNTU-CVE-2026-0003", "linux"),
	})
	got, _, err := ParseOSVAllReportFiltered(bytes.NewReader(archive), "noble", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("nil keep must retain every package: %v", keysOf(got))
	}
}

// TestOSVArchiveParsedOnceOnFreshDownload asserts a fresh download decompresses
// and fully parses the archive once per scan: the cache Validate hook parses the
// whole stream and the fetch reuses that result rather than parsing again.
func TestOSVArchiveParsedOnceOnFreshDownload(t *testing.T) {
	archive := buildOSVArchive(t, map[string][]byte{
		"a.json": osvCVERecord("UBUNTU-CVE-2026-0001", "openssl"),
	})

	var fullParses int
	osvFullParseHook = func() { fullParses++ }
	defer func() { osvFullParseHook = nil }()

	c := client(t, func(r *http.Request) (*http.Response, error) {
		return response(archive), nil
	})
	c.OSVURL = "https://synthetic.invalid/osv"

	adv, _, fr, err := c.FetchOSVReport(context.Background(), "noble")
	if err != nil {
		t.Fatalf("fresh download: %v", err)
	}
	if !fr.Available || len(adv) == 0 {
		t.Fatalf("fresh download produced no usable feed: %+v", fr)
	}
	if fullParses != 1 {
		t.Fatalf("archive must be fully parsed exactly once per scan, got %d", fullParses)
	}
}

// TestOSVArchiveParsedOnceOnRefreshOverExistingCache pins the memory fix for a
// refresh (HTTP 200) when a cache already exists: the cache validates only the
// new body and defers the old blob's parse, so the archive is fully parsed
// exactly once even though the superseded blob is promoted to last-known-good.
// Before the fix this path parsed twice (old blob to validate on load, then the
// new body), holding two parse results at once.
func TestOSVArchiveParsedOnceOnRefreshOverExistingCache(t *testing.T) {
	v1 := buildOSVArchive(t, map[string][]byte{
		"a.json": osvCVERecord("UBUNTU-CVE-2026-0001", "openssl"),
	})
	v2 := buildOSVArchive(t, map[string][]byte{
		"a.json": osvCVERecord("UBUNTU-CVE-2026-0001", "openssl"),
		"b.json": osvCVERecord("UBUNTU-CVE-2026-0002", "openssl"),
	})
	serve := v1
	c := client(t, func(r *http.Request) (*http.Response, error) {
		return response(serve), nil // no ETag: every refresh is an unconditional 200
	})
	c.OSVURL = "https://synthetic.invalid/osv"

	// Prime the cache with v1.
	if _, _, fr, err := c.FetchOSVReport(context.Background(), "noble"); err != nil || !fr.Available {
		t.Fatalf("prime: %v %+v", err, fr)
	}

	var fullParses int
	osvFullParseHook = func() { fullParses++ }
	defer func() { osvFullParseHook = nil }()

	// Refresh with v2: a 200 over the existing cache must parse only the new body.
	serve = v2
	adv, _, fr, err := c.FetchOSVReport(context.Background(), "noble")
	if err != nil || !fr.Available || len(adv) == 0 {
		t.Fatalf("refresh: %v %+v", err, fr)
	}
	if fullParses != 1 {
		t.Fatalf("a 200 refresh over an existing cache must fully parse once, got %d", fullParses)
	}
}

// TestOSVFilteredCachedReadParsedOnce asserts the single-full-parse property on
// a warm cache read: when the server answers the conditional request with 304
// the fetch parses only the cached blob (to validate it) and reuses that result,
// so the archive is decompressed and parsed exactly once.
func TestOSVFilteredCachedReadParsedOnce(t *testing.T) {
	archive := buildOSVArchive(t, map[string][]byte{
		"a.json": osvCVERecord("UBUNTU-CVE-2026-0001", "openssl"),
	})
	c := client(t, func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("If-None-Match") == `"v1"` {
			return &http.Response{StatusCode: http.StatusNotModified, Header: make(http.Header), Body: http.NoBody}, nil
		}
		resp := response(archive)
		resp.Header.Set("ETag", `"v1"`)
		return resp, nil
	})
	c.OSVURL = "https://synthetic.invalid/osv"

	// Prime the cache, storing the ETag so the next read is conditional.
	if _, _, fr, err := c.FetchOSVReport(context.Background(), "noble"); err != nil || !fr.Available {
		t.Fatalf("prime: %v %+v", err, fr)
	}

	var fullParses int
	osvFullParseHook = func() { fullParses++ }
	defer func() { osvFullParseHook = nil }()

	// Warm read: the server returns 304, so only the cached blob is parsed, once.
	if _, _, fr, err := c.FetchOSVReport(context.Background(), "noble"); err != nil || !fr.Available {
		t.Fatalf("cached read: %v %+v", err, fr)
	}
	if fullParses != 1 {
		t.Fatalf("a cached read must fully parse once, got %d", fullParses)
	}
}

// TestBuildFeedSetFilterPreservesFindings is the end-to-end guarantee: a scan
// that scopes the retained OSV advisories to its inventory produces exactly the
// same correlation findings as one that retains every advisory. The filter only
// drops advisories the engine would never have looked up.
func TestBuildFeedSetFilterPreservesFindings(t *testing.T) {
	inv := betaLikeInventory()

	// Records for installed/alias packages plus noise for packages the host does
	// not install (which the filter drops but the engine never reads).
	files := map[string][]byte{
		"openssl.json": osvCVERecord("UBUNTU-CVE-2026-0001", "openssl"),
		"linux.json":   osvCVERecord("UBUNTU-CVE-2026-0002", "linux"),
		"noise1.json":  osvCVERecord("UBUNTU-CVE-2026-1001", "zzz-unused-a"),
		"noise2.json":  osvCVERecord("UBUNTU-CVE-2026-1002", "zzz-unused-b"),
		"noise3.json":  osvCVERecord("UBUNTU-CVE-2026-1003", "bash"),
	}
	osv := buildOSVArchive(t, files)
	oval := fixture(t, "feeds/oval/com.ubuntu.noble.cve.oval-excerpt-CVE-2024-11003.xml.bz2")
	newClient := func() *Client {
		c := client(t, func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.Path, "osv") {
				return response(osv), nil
			}
			return response(oval), nil
		})
		c.OSVURL = "https://synthetic.invalid/osv"
		c.OVALBaseURL = "https://synthetic.invalid"
		return c
	}

	filtered := newClient().BuildFeedSet(context.Background(), BuildOptions{Codename: "noble", EnableKEV: false, Inventory: inv})
	unfiltered := newClient().BuildFeedSet(context.Background(), BuildOptions{Codename: "noble", EnableKEV: false})

	// The filtered feed set must be strictly smaller (noise dropped) but still
	// carry the wanted keys.
	if len(filtered.Advisories) >= len(unfiltered.Advisories) {
		t.Fatalf("filtered feed set should drop noise: filtered=%d unfiltered=%d", len(filtered.Advisories), len(unfiltered.Advisories))
	}
	if _, ok := unfiltered.Advisories["zzz-unused-a"]; !ok {
		t.Fatalf("unfiltered feed set should still carry noise (test is not exercising the filter)")
	}
	if _, ok := filtered.Advisories["zzz-unused-a"]; ok {
		t.Fatalf("filtered feed set must not carry non-installed noise")
	}

	fFindings := correlate.Correlate(inv, filtered).Findings
	uFindings := correlate.Correlate(inv, unfiltered).Findings
	if !reflect.DeepEqual(fFindings, uFindings) {
		t.Fatalf("filtering changed findings:\n filtered=%d\n unfiltered=%d", len(fFindings), len(uFindings))
	}
}

// corruptTailOSVArchive builds a tar.xz whose first record is a valid openssl
// advisory but whose stream is truncated inside a later record: the xz layer
// decompresses cleanly, so a check that stopped at the first usable record would
// accept it, yet a full parse hits an unexpected EOF reading the truncated
// record. It models a download that goes bad after its first advisory.
func corruptTailOSVArchive(t *testing.T) []byte {
	t.Helper()
	var raw bytes.Buffer
	w := tar.NewWriter(&raw)
	recs := []struct {
		name string
		data []byte
	}{
		{"a.json", osvCVERecord("UBUNTU-CVE-2026-0001", "openssl")},
		{"b.json", bytes.Repeat([]byte("x"), 4096)},
	}
	for _, r := range recs {
		if err := w.WriteHeader(&tar.Header{Name: r.name, Mode: 0600, Size: int64(len(r.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(r.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// Drop the trailer and the tail of record b so the tar stream ends mid-record.
	b := raw.Bytes()
	b = b[:len(b)-3072]
	var out bytes.Buffer
	x, err := xz.NewWriter(&out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := x.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// TestFetchOSVCorruptTailKeepsGoodCache is the regression test for the cache
// validator stopping at the first usable record: a download whose tail is
// corrupt must be rejected before promotion so the existing good cache is kept
// and served, and a previously promoted last-known-good blob must not be
// displaced by the corrupt bytes.
func TestFetchOSVCorruptTailKeepsGoodCache(t *testing.T) {
	v1 := buildOSVArchive(t, map[string][]byte{
		"a.json": osvCVERecord("UBUNTU-CVE-2026-0001", "openssl"),
	})
	v2 := buildOSVArchive(t, map[string][]byte{
		"a.json": osvCVERecord("UBUNTU-CVE-2026-0001", "openssl"),
		"b.json": osvCVERecord("UBUNTU-CVE-2026-0002", "openssl"),
	})
	corrupt := corruptTailOSVArchive(t)
	// Guard: the corrupt archive must actually fail a full parse, or the test
	// would pass vacuously.
	if _, _, err := ParseOSVAllReport(bytes.NewReader(corrupt), "noble"); err == nil {
		t.Fatal("setup: corrupt-tail archive must fail a full parse")
	}

	root := t.TempDir()
	serve := v1
	cc, err := cache.New(cache.Config{Root: root, HTTPClient: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return response(serve), nil
	})}, MaxRetries: 1, Sleep: func(time.Duration) {}})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(cc)
	c.OSVURL = "https://synthetic.invalid/osv"

	// Prime with v1 (becomes the current cache), then fetch v2 (promotes v1 to
	// last-known-good and makes v2 the current cache).
	if _, _, fr, err := c.FetchOSVReport(context.Background(), "noble"); err != nil || !fr.Available {
		t.Fatalf("prime v1: %v %+v", err, fr)
	}
	serve = v2
	want, _, fr, err := c.FetchOSVReport(context.Background(), "noble")
	if err != nil || !fr.Available || len(want) == 0 {
		t.Fatalf("store v2: %v %+v", err, fr)
	}

	// The corrupt download must not be promoted: the good v2 cache is served.
	serve = corrupt
	got, _, fr, err := c.FetchOSVReport(context.Background(), "noble")
	if !fr.Available {
		t.Fatalf("good cache must still be served: %+v", fr)
	}
	if err == nil {
		t.Fatalf("a corrupt download must surface a refresh error")
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("served advisories must match the good cache, not the corrupt download")
	}

	// On disk, the current blob must still be v2 and the LKG must still be v1.
	blob := filepath.Join(root, "osv", "osv-all.tar.xz")
	if cur, err := os.ReadFile(blob); err != nil || !bytes.Equal(cur, v2) {
		t.Fatalf("current cache blob must stay the good v2 archive (err=%v equal=%v)", err, bytes.Equal(cur, v2))
	}
	if lkg, err := os.ReadFile(blob + ".lkg"); err != nil || !bytes.Equal(lkg, v1) {
		t.Fatalf("LKG must stay the previous good v1 archive, not be displaced (err=%v equal=%v)", err, bytes.Equal(lkg, v1))
	}
}

// TestFetchOVALCorruptTailKeepsGoodCache is the OVAL analogue of
// TestFetchOSVCorruptTailKeepsGoodCache: a bzip2 blob truncated after its first
// vulnerability definition must be rejected before promotion so the existing
// good cache is kept and served and the last-known-good blob is not displaced.
func TestFetchOVALCorruptTailKeepsGoodCache(t *testing.T) {
	v1 := fixture(t, "feeds/oval/com.ubuntu.noble.cve.oval-excerpt-CVE-2024-11003.xml.bz2")
	v2 := fixture(t, "feeds/oval/synthetic-f4-mozjs-needed.xml.bz2")
	corrupt := v1[:len(v1)-64] // truncate the bzip2 stream's tail
	// Guard: the truncated blob must actually fail a full parse.
	if _, err := ParseOVALBzip2(bytes.NewReader(corrupt), "noble"); err == nil {
		t.Fatal("setup: truncated OVAL must fail a full parse")
	}

	root := t.TempDir()
	serve := v1
	cc, err := cache.New(cache.Config{Root: root, HTTPClient: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return response(serve), nil
	})}, MaxRetries: 1, Sleep: func(time.Duration) {}})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(cc)
	c.OVALBaseURL = "https://synthetic.invalid"

	// Prime with v1, then fetch v2 (promotes v1 to last-known-good).
	if _, fr, err := c.FetchOVAL(context.Background(), "noble"); err != nil || !fr.Available {
		t.Fatalf("prime v1: %v %+v", err, fr)
	}
	serve = v2
	want, fr, err := c.FetchOVAL(context.Background(), "noble")
	if err != nil || !fr.Available || want == nil {
		t.Fatalf("store v2: %v %+v", err, fr)
	}

	// The corrupt download must not be promoted: the good v2 cache is served.
	serve = corrupt
	got, fr, err := c.FetchOVAL(context.Background(), "noble")
	if !fr.Available {
		t.Fatalf("good cache must still be served: %+v", fr)
	}
	if err == nil {
		t.Fatalf("a corrupt download must surface a refresh error")
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("served OVAL model must match the good cache, not the corrupt download")
	}

	// On disk, the current blob must still be v2 and the LKG must still be v1.
	blob := filepath.Join(root, "oval", "com.ubuntu.noble.cve.oval.xml.bz2")
	if cur, err := os.ReadFile(blob); err != nil || !bytes.Equal(cur, v2) {
		t.Fatalf("current cache blob must stay the good v2 archive (err=%v equal=%v)", err, bytes.Equal(cur, v2))
	}
	if lkg, err := os.ReadFile(blob + ".lkg"); err != nil || !bytes.Equal(lkg, v1) {
		t.Fatalf("LKG must stay the previous good v1 archive, not be displaced (err=%v equal=%v)", err, bytes.Equal(lkg, v1))
	}
}

func keysOf(m map[string][]correlate.Advisory) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
