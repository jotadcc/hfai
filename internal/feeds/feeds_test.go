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
	if _, err := ParseOVALBzip2(bytes.NewReader(oval), "noble"); err == nil {
		t.Fatal("unresolved OVAL definition accepted")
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
		a, f, e := c.FetchOSV(context.Background(), "noble")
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
func TestTrackerGuidanceDocumented(t *testing.T) {
	if !strings.Contains(trackerProductionGuidance, "not intended for production or automated use") {
		t.Fatal("guidance missing")
	}
	if defaultTrackerLimit != 100 {
		t.Fatal("review tracker call volume")
	}
}
