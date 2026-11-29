package feeds

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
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
// and fully parses the archive once per scan: the cache Validate hook uses the
// cheap osvArchiveUsable streaming check, not a second full parse.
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

// TestOSVFilteredCachedReadParsedOnce asserts the same single-full-parse
// property on a warm cache read (the previous code parsed the archive twice
// there: once in the Validate hook, once to use).
func TestOSVFilteredCachedReadParsedOnce(t *testing.T) {
	archive := buildOSVArchive(t, map[string][]byte{
		"a.json": osvCVERecord("UBUNTU-CVE-2026-0001", "openssl"),
	})
	calls := 0
	c := client(t, func(r *http.Request) (*http.Response, error) {
		calls++
		return response(archive), nil
	})
	c.OSVURL = "https://synthetic.invalid/osv"

	// Prime the cache.
	if _, _, fr, err := c.FetchOSVReport(context.Background(), "noble"); err != nil || !fr.Available {
		t.Fatalf("prime: %v %+v", err, fr)
	}

	var fullParses int
	osvFullParseHook = func() { fullParses++ }
	defer func() { osvFullParseHook = nil }()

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

// TestOSVArchiveUsableParity checks the cheap streaming Validate hook makes the
// same usable/not-usable decision as the full parse + osvUsable, so swapping it
// in does not change which blobs the cache accepts.
func TestOSVArchiveUsableParity(t *testing.T) {
	// An archive that carries an advisory is usable.
	withAdv := buildOSVArchive(t, map[string][]byte{
		"a.json": osvCVERecord("UBUNTU-CVE-2026-0001", "openssl"),
	})
	if err := osvArchiveUsable(bytes.NewReader(withAdv), "noble"); err != nil {
		t.Fatalf("archive with an advisory must be usable: %v", err)
	}
	adv, _, err := ParseOSVAllReport(bytes.NewReader(withAdv), "noble")
	if err != nil || osvUsable(adv) != nil {
		t.Fatalf("full parse disagrees: err=%v usable=%v", err, osvUsable(adv))
	}

	// An archive with only a non-advisory record (an LSN livepatch notice) is not
	// usable — the streaming check must reach EOF without an advisory.
	lsn := []byte(`{"id":"LSN-0100-1","affected":[{"package":{"ecosystem":"Ubuntu:Pro:24.04:LTS","name":"linux"}}]}`)
	noAdv := buildOSVArchive(t, map[string][]byte{"lsn.json": lsn})
	if err := osvArchiveUsable(bytes.NewReader(noAdv), "noble"); err == nil {
		t.Fatalf("archive with no advisory must be reported unusable")
	}
	adv2, _, err := ParseOSVAllReport(bytes.NewReader(noAdv), "noble")
	if err != nil {
		t.Fatal(err)
	}
	if osvUsable(adv2) == nil {
		t.Fatalf("full parse should also reject the no-advisory archive")
	}

	// An unsupported codename is rejected up front, matching the full parse.
	if err := osvArchiveUsable(bytes.NewReader(withAdv), "jammy"); err == nil {
		t.Fatalf("unsupported codename must be rejected")
	}
}

func keysOf(m map[string][]correlate.Advisory) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
