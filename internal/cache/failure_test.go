package cache

import (
	"context"
	"errors"
	"io/fs"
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
	acceptAll := func([]byte) error { return nil }
	rejectAll := func([]byte) error { return errors.New("synthetic: not a real feed format") }

	for _, tc := range []struct {
		name string
		// handler drives the httptest.Server for this case.
		handler http.HandlerFunc
		// validate stands in for Request.Validate. HTTP-error cases use
		// acceptAll, so a validator that happened to reject the body could
		// never mask the server error being misread as success; only the
		// "invalid body" case uses rejectAll.
		validate func([]byte) error
		// wantErrContains, when non-empty, must appear in the returned
		// error so the failure is pinned to its actual cause rather than
		// just "err != nil".
		wantErrContains string
	}{
		{"internal server error", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) }, acceptAll, "HTTP 500"},
		{"service unavailable", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }, acceptAll, "HTTP 503"},
		{"too many requests", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }, acceptAll, "HTTP 429"},
		{"connection closed mid-request", hijackAndClose, acceptAll, ""},
		{"hangs past the request timeout", func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
			}
		}, acceptAll, ""},
		{"invalid body that fails validation", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("this is not a valid feed document"))
		}, rejectAll, "failed validation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()

			c, err := New(fastConfig(t.TempDir(), &http.Client{}))
			if err != nil {
				t.Fatal(err)
			}
			req := Request{Source: "synthetic", URL: srv.URL + "/feed", SchemaVersion: 1, Validate: tc.validate}

			result, err := c.Fetch(context.Background(), req)
			if err == nil {
				t.Fatalf("expected an error, got %+v", result)
			}
			if result.Freshness.Available {
				t.Fatalf("expected Freshness.Available=false with no usable cache, got %+v", result.Freshness)
			}
			if tc.wantErrContains != "" && !strings.Contains(err.Error(), tc.wantErrContains) {
				t.Fatalf("error %q does not mention %q", err.Error(), tc.wantErrContains)
			}
			if tc.name != "invalid body that fails validation" && strings.Contains(err.Error(), "failed validation") {
				t.Fatalf("error %q wrongly attributes a non-validation failure to Validate", err.Error())
			}
			assertClean(t, err.Error())
		})
	}
}

// toggleTransport is an http.RoundTripper that either fails every request
// with a deterministic dial-style error (down) or forwards every request to
// a real httptest.Server at addr. Switching via this flag, rather than
// closing and hoping a real listener's port stays free, means "server is
// down" never races with something else on the machine grabbing the port.
type toggleTransport struct {
	down bool
	addr string
}

func (tt *toggleTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if tt.down {
		return nil, errors.New("synthetic: dial tcp: connection refused")
	}
	clone := req.Clone(req.Context())
	clone.URL.Scheme = "http"
	clone.URL.Host = tt.addr
	clone.Host = tt.addr
	return http.DefaultTransport.RoundTrip(clone)
}

// TestFetchRecoversAfterRealServerComesBack confirms a source that was fully
// down (a deterministic dial error) and then comes back online refetches
// successfully rather than staying stuck unavailable.
func TestFetchRecoversAfterRealServerComesBack(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("real-data"))
	}))
	defer srv.Close()

	transport := &toggleTransport{down: true, addr: srv.Listener.Addr().String()}
	root := t.TempDir()
	c, err := New(fastConfig(root, &http.Client{Transport: transport}))
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Source: "synthetic", URL: "http://synthetic.invalid/feed", SchemaVersion: 1}
	result, err := c.Fetch(context.Background(), req)
	if err == nil || result.Freshness.Available {
		t.Fatalf("expected unavailable with the server down: %+v %v", result, err)
	}
	assertClean(t, err.Error())

	transport.down = false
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
// permissions produces a clean permission error rather than a panic. The
// server behind the request answers normally, so the directory permissions
// are the only possible source of failure: a dial-style error here would
// mask the thing this test is meant to exercise. Skipped when running as
// root, since root ignores Unix permission bits and the permission-denial
// this test relies on would never trigger.
func TestUnreadableCacheDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: permission bits don't restrict root, so this case can't be exercised")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("real-data"))
	}))
	defer srv.Close()

	root := t.TempDir()
	c, err := New(fastConfig(root, &http.Client{}))
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Source: "synthetic", URL: srv.URL + "/feed", SchemaVersion: 1}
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
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("expected a permission error, got %v", err)
	}
	if result.Freshness.Available {
		t.Fatalf("expected Freshness.Available=false with a permission error, got %+v", result.Freshness)
	}
	assertClean(t, err.Error())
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
	defer srv.Close()

	transport := &toggleTransport{addr: srv.Listener.Addr().String()}
	root := t.TempDir()
	cfg := fastConfig(root, &http.Client{Transport: transport})
	cfg.Clock = func() time.Time { return now }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Source: "synthetic", URL: "http://synthetic.invalid/feed", SchemaVersion: 1}
	if _, err := c.Fetch(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	transport.down = true // network now down; nothing left to refetch from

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
