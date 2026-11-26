package cache

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fastConfig returns a Config tuned for quick, deterministic failure tests:
// no retries, no real sleeping, and a short per-request timeout so a hanging
// handler is bounded.
func fastConfig(root string, httpClient *http.Client) Config {
	return Config{
		Root:           root,
		HTTPClient:     httpClient,
		RequestTimeout: 150 * time.Millisecond,
		MaxRetries:     0,
		Sleep:          func(time.Duration) {},
	}
}

// denylist mirrors the profanity/insult denylist already used by
// internal/render and internal/score tests, so error text surfaced by the
// cache never reads unprofessional.
var denylist = []string{"f#ck", "f*ck", "fuck", "fck", "sh*t", "sh#t", "shit", "crap", "damn", "bitch", "asshole", "idiot", "stupid", "dumb", "screwed"}

// assertClean fails the test if s looks like a panic/stack trace or contains
// a denylisted word.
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

// hijackAndClose is an http.HandlerFunc that accepts the connection and
// closes it immediately without writing a response, simulating a server that
// drops the connection mid-request.
func hijackAndClose(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	conn.Close()
}

// TestFetchAgainstRealServerFailures drives Cache.Fetch against a real
// httptest.Server (a real TCP listener, not an in-process fake transport) so
// retry/timeout/connection-handling code is exercised for real. Every case
// starts from an empty cache: no cache, no LKG, so the only possible outcomes
// are a clean "unavailable" result or a successful fetch; never a panic.
func TestFetchAgainstRealServerFailures(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"internal server error", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) }},
		{"service unavailable", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }},
		{"too many requests", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }},
		{"connection closed mid-request", hijackAndClose},
		{"hangs past the request timeout", func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
			}
		}},
		{"invalid body that fails validation", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("this is not a valid feed document"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()

			c, err := New(fastConfig(t.TempDir(), &http.Client{}))
			if err != nil {
				t.Fatal(err)
			}
			req := Request{Source: "synthetic", URL: srv.URL + "/feed", SchemaVersion: 1, Validate: func(b []byte) error {
				return errors.New("synthetic: not a real feed format")
			}}

			result, err := c.Fetch(context.Background(), req)
			if err == nil {
				t.Fatalf("expected an error, got %+v", result)
			}
			if result.Freshness.Available {
				t.Fatalf("expected Freshness.Available=false with no usable cache, got %+v", result.Freshness)
			}
			assertClean(t, err.Error())
		})
	}
}

// TestFetchRecoversAfterRealServerComesBack confirms a source that was fully
// down (connection refused against a closed real listener) and then comes
// back online refetches successfully rather than staying stuck unavailable.
func TestFetchRecoversAfterRealServerComesBack(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("real-data"))
	}))
	url := srv.URL + "/feed"
	srv.Close() // closed before any request: connection refused

	root := t.TempDir()
	c, err := New(fastConfig(root, &http.Client{}))
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Source: "synthetic", URL: url, SchemaVersion: 1}
	result, err := c.Fetch(context.Background(), req)
	if err == nil || result.Freshness.Available {
		t.Fatalf("expected unavailable with the server down: %+v %v", result, err)
	}
	assertClean(t, err.Error())

	srv2 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("real-data"))
	}))
	// Rebind the original closed address isn't guaranteed available, so point
	// the request at a freshly started server instead.
	srv2.Start()
	defer srv2.Close()
	req.URL = srv2.URL + "/feed"
	result, err = c.Fetch(context.Background(), req)
	if err != nil || string(result.Data) != "real-data" || !result.Freshness.Available {
		t.Fatalf("expected a clean recovery: %+v %v", result, err)
	}
}

// corruptCase writes blob/meta content directly into the cache layout for a
// Request via setup, then returns a fresh Cache pointed at an always-failing
// server, so the only way Fetch can succeed is by trusting (or rejecting) the
// corrupted files already on disk.
func corruptCase(t *testing.T, setup func(blobPath, metaPath string)) (Result, error) {
	t.Helper()
	root := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer srv.Close()
	c, err := New(fastConfig(root, &http.Client{}))
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Source: "synthetic", URL: srv.URL + "/feed", SchemaVersion: 1}
	if err := os.MkdirAll(filepath.Join(root, req.Source), 0o755); err != nil {
		t.Fatal(err)
	}
	setup(c.blobPath(req), c.metaPath(req))
	return c.Fetch(context.Background(), req)
}

// writeBlobAndMeta writes blob content and a meta file whose checksum/schema
// are computed from checksumOf (independently of blob, so a mismatch can be
// injected on purpose), returning a setup func for corruptCase.
func writeBlobAndMeta(t *testing.T, blob, checksumOf []byte, schema int) func(blobPath, metaPath string) {
	t.Helper()
	return func(blobPath, metaPath string) {
		if err := os.WriteFile(blobPath, blob, 0o600); err != nil {
			t.Fatal(err)
		}
		m := &meta{Source: "synthetic", SchemaVersion: schema, Checksum: checksum(checksumOf)}
		if err := writeMeta(metaPath, m); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCorruptCacheNeverPanics exercises several distinct corruption shapes
// (truncated, garbage, zero-byte blob, and a meta file naming the wrong
// schema version or holding garbage JSON) against a Cache whose network is
// down, so recovery is impossible: the result must be a clean "unavailable"
// outcome, never a panic or a value read from unvalidated data.
func TestCorruptCacheNeverPanics(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(blobPath, metaPath string)
	}{
		{"truncated blob, checksum now mismatches", writeBlobAndMeta(t, []byte("trunc"), []byte("full-blob-content-plus-more"), 1)},
		{"garbage blob bytes, checksum now mismatches", writeBlobAndMeta(t, []byte{0x00, 0xff, 0x13, 0x37, 0x00, 0x00}, []byte("originally-good-data"), 1)},
		{"zero-byte blob", writeBlobAndMeta(t, nil, []byte("something"), 1)},
		{"meta names the wrong schema version", writeBlobAndMeta(t, []byte("blob"), []byte("blob"), 99)},
		{"meta is garbage JSON", func(blobPath, metaPath string) {
			if err := os.WriteFile(blobPath, []byte("blob"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(metaPath, []byte("{not json"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"blob present, meta missing entirely", func(blobPath, metaPath string) {
			if err := os.WriteFile(blobPath, []byte("blob"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := corruptCase(t, tc.setup)
			if err == nil {
				t.Fatalf("expected an error recovering from %s, got %+v", tc.name, result)
			}
			if result.Freshness.Available {
				t.Fatalf("corrupted cache + down network must report unavailable, got %+v", result.Freshness)
			}
			assertClean(t, err.Error())
		})
	}
}

// TestCacheRootIsARegularFile confirms New fails cleanly (no panic) when the
// configured cache root path already exists as a regular file rather than a
// directory.
func TestCacheRootIsARegularFile(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(root, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := New(Config{Root: root})
	if err == nil {
		t.Fatal("expected New to fail when Root is a regular file")
	}
	assertClean(t, err.Error())
}

// TestUnreadableCacheDirectory confirms a cache source directory with no
// permissions produces a clean error rather than a panic. Skipped when
// running as root, since root ignores Unix permission bits and the
// permission-denial this test relies on would never trigger.
func TestUnreadableCacheDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: permission bits don't restrict root, so this case can't be exercised")
	}
	root := t.TempDir()
	c, err := New(fastConfig(root, &http.Client{Transport: failingTransport{}}))
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Source: "synthetic", URL: "https://synthetic.invalid/feed", SchemaVersion: 1}
	sourceDir := filepath.Join(root, req.Source)
	if err := os.MkdirAll(sourceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sourceDir, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(sourceDir, 0o755) // restore so t.TempDir() cleanup can remove it

	result, err := c.Fetch(context.Background(), req)
	if err == nil {
		t.Fatalf("expected an error with an unreadable cache directory, got %+v", result)
	}
	assertClean(t, err.Error())
}

// failingTransport fails every request with a dial-style error, standing in
// for a host with no network connectivity at all.
type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("synthetic: dial tcp: no network")
}

// TestStaleWithinWindowServedBeyondWindowRejected confirms the documented
// staleness behaviour end to end against a real (but now-unreachable) server:
// cached data within the staleness window is still served when the network is
// down, and the same cached data beyond the window is rejected as unavailable
// (docs/architecture.md §Offline cache).
func TestStaleWithinWindowServedBeyondWindowRejected(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("cached-data"))
	}))
	root := t.TempDir()
	cfg := fastConfig(root, &http.Client{})
	cfg.Clock = func() time.Time { return now }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Source: "synthetic", URL: srv.URL + "/feed", SchemaVersion: 1}
	if _, err := c.Fetch(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	srv.Close() // network now down; nothing left to refetch from

	now = now.Add(StaleWindow - time.Hour) // still within the allowed window
	result, err := c.Fetch(context.Background(), req)
	if err == nil || !result.Freshness.Available || string(result.Data) != "cached-data" {
		t.Fatalf("expected the stale-but-within-window cache to still be served: %+v %v", result, err)
	}

	now = now.Add(2 * time.Hour) // now beyond the 14-day window
	result, err = c.Fetch(context.Background(), req)
	if err == nil || result.Freshness.Available {
		t.Fatalf("expected the cache beyond the staleness window to be rejected: %+v %v", result, err)
	}
	assertClean(t, err.Error())
}
