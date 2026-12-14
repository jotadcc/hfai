package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/feeds"
)

// The feed and API records are synthetic.
func TestUpdateCommandRealStreams(t *testing.T) {
	doc := `{"vulnerabilities":[]}`
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	_, _ = z.Write([]byte(doc))
	_ = z.Close()
	hash := sha256.Sum256([]byte(doc))
	meta := fmt.Sprintf("size:%d\ngzSize:%d\nsha256:%x\nlastModifiedDate:2002-06-01T00:00:00Z\n", len(doc), compressed.Len(), hash)
	records := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api":
			if records {
				fmt.Fprint(w, `{"totalResults":1,"startIndex":0,"resultsPerPage":2000,"vulnerabilities":[{"cve":{"id":"CVE-2002-0001","lastModified":"2002-06-01T00:30:00Z","vulnStatus":"Analyzed","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":5}}]}}}]}`)
			} else {
				fmt.Fprint(w, `{"totalResults":0,"startIndex":0,"resultsPerPage":2000,"vulnerabilities":[]}`)
			}
		case r.URL.Path == "/nvdcve-2.0-2002.meta":
			fmt.Fprint(w, meta)
		case r.URL.Path == "/nvdcve-2.0-2002.json.gz":
			_, _ = w.Write(compressed.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	oldFactory, oldNow, oldTTY, oldConfig := newNVDClient, now, stderrIsTerminal, cacheConfig
	t.Cleanup(func() { newNVDClient, now, stderrIsTerminal, cacheConfig = oldFactory, oldNow, oldTTY, oldConfig })
	cacheConfig = cache.Config{Root: t.TempDir(), HTTPClient: server.Client()}
	current := time.Date(2002, 6, 1, 0, 0, 0, 0, time.UTC)
	now = func() time.Time { return current }
	stderrIsTerminal = func() bool { return false }
	newNVDClient = func(c *cache.Cache) *feeds.Client {
		client := feeds.NewClient(c)
		client.NVDFeedURL = server.URL
		client.NVDBaseURL = server.URL + "/api"
		client.NVDGapSleep = func(context.Context, time.Duration) error { return nil }
		return client
	}
	for _, tc := range []struct {
		name             string
		full, apiRecords bool
		advance          time.Duration
		result, status   string
	}{
		{"cold", false, false, 0, "NVD update complete:", "yearly feeds to download"},
		{"full", true, false, 0, "NVD update complete:", "yearly feeds to download"},
		{"incremental", false, true, time.Hour, "NVD update complete:", "NVD API chunk"},
		{"up-to-date", false, false, time.Hour, "NVD database is up to date", "NVD API chunk"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current = current.Add(tc.advance)
			records = tc.apiRecords
			var stdout, stderr bytes.Buffer
			if code := updateCommand(&stdout, &stderr, tc.full); code != 0 {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
			if !strings.HasPrefix(stdout.String(), tc.result) || strings.Count(stdout.String(), "\n") != 1 || strings.Contains(stdout.String(), "chunk") || strings.Contains(stdout.String(), "yearly feeds") {
				t.Fatalf("stdout: %q", stdout.String())
			}
			if !strings.Contains(stderr.String(), tc.status) || strings.ContainsAny(stderr.String(), "\r\x1b") {
				t.Fatalf("stderr: %q", stderr.String())
			}
		})
	}
}
