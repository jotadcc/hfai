package cache

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestCacheRecoveryAndFreshness(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	status := http.StatusOK
	body := "first"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status == http.StatusNotModified && r.Header.Get("If-None-Match") != "tag" {
			t.Error("missing validator")
		}
		w.Header().Set("ETag", "tag")
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte(body))
		}
	})
	c, err := New(Config{Root: t.TempDir(), HTTPClient: &http.Client{Transport: testTransport{handler}}, Clock: func() time.Time { return now }, MaxRetries: 1, Sleep: func(time.Duration) {}})
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Source: "synthetic", URL: "https://synthetic.invalid/feed", SchemaVersion: 1}
	first, err := c.Fetch(context.Background(), req)
	if err != nil || string(first.Data) != "first" {
		t.Fatalf("first: %+v %v", first, err)
	}
	now = now.Add(time.Hour)
	status = http.StatusNotModified
	second, err := c.Fetch(context.Background(), req)
	if err != nil || !second.NotModified || string(second.Data) != "first" || !second.Freshness.FetchedAt.Equal(now) {
		t.Fatalf("304: %+v %v", second, err)
	}
	status = http.StatusOK
	body = "second"
	if _, err = c.Fetch(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(c.blobPath(req), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	status = http.StatusServiceUnavailable
	fallback, err := c.Fetch(context.Background(), req)
	if err == nil || !fallback.UsedLKG || !fallback.Freshness.Stale || !fallback.Freshness.Available || string(fallback.Data) != "first" {
		t.Fatalf("fallback: %+v %v", fallback, err)
	}
	now = now.Add(StaleWindow + time.Second)
	fallback, err = c.Fetch(context.Background(), req)
	if err == nil || fallback.Freshness.Available {
		t.Fatalf("expired: %+v %v", fallback, err)
	}
}

func TestFreshnessBoundaries(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c, err := New(Config{Root: t.TempDir(), Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		age              time.Duration
		stale, available bool
	}{{FreshWindow - time.Second, false, true}, {FreshWindow, true, true}, {StaleWindow, true, true}, {StaleWindow + time.Second, true, false}} {
		f := c.freshness("synthetic", now.Add(-tc.age))
		if f.Stale != tc.stale || f.Available != tc.available {
			t.Errorf("age %v: %+v", tc.age, f)
		}
	}
}

type testTransport struct{ handler http.Handler }

func (tr testTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	tr.handler.ServeHTTP(rec, r)
	return rec.Result(), nil
}

// TestFetchFileFileBacked exercises the file-backed FetchFile path end to end:
// a fresh download is streamed to a cache file whose on-disk bytes match, a
// conditional 304 serves the same file, a corrupt blob falls back to the
// last-known-good file, and a download that fails ValidateFile never overwrites
// a good cache. ValidateFile is given the path, never the bytes.
func TestFetchFileFileBacked(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	status := http.StatusOK
	body := "first"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "tag")
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte(body))
		}
	})
	c, err := New(Config{Root: t.TempDir(), HTTPClient: &http.Client{Transport: testTransport{handler}}, Clock: func() time.Time { return now }, MaxRetries: 1, Sleep: func(time.Duration) {}})
	if err != nil {
		t.Fatal(err)
	}
	// ValidateFile accepts any non-empty file read from its path.
	validate := func(path string) error {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if len(b) == 0 {
			return errors.New("empty file")
		}
		return nil
	}
	req := Request{Source: "filebacked", URL: "https://synthetic.invalid/feed", SchemaVersion: 1, ValidateFile: validate}

	path, fr, err := c.FetchFile(context.Background(), req)
	if err != nil || !fr.Available {
		t.Fatalf("first: %v %+v", err, fr)
	}
	if got, _ := os.ReadFile(path); string(got) != "first" {
		t.Fatalf("cache file = %q, want first", got)
	}

	// 304 keeps the same file.
	now = now.Add(time.Hour)
	status = http.StatusNotModified
	path2, _, err := c.FetchFile(context.Background(), req)
	if err != nil || path2 != path {
		t.Fatalf("304: path %q (want %q) err %v", path2, path, err)
	}
	if got, _ := os.ReadFile(path2); string(got) != "first" {
		t.Fatalf("304 cache file = %q, want first", got)
	}

	// A second good download promotes "first" to last-known-good.
	status = http.StatusOK
	body = "second"
	if _, _, err := c.FetchFile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	// Corrupt the live blob, then an outage falls back to the LKG file ("first").
	if err := os.WriteFile(c.blobPath(req), []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	status = http.StatusServiceUnavailable
	lkgPath, fr, err := c.FetchFile(context.Background(), req)
	if err == nil || !fr.Available || !fr.Stale {
		t.Fatalf("LKG fallback: path %q fr %+v err %v", lkgPath, fr, err)
	}
	if got, _ := os.ReadFile(lkgPath); string(got) != "first" {
		t.Fatalf("LKG file = %q, want first", got)
	}
}

// TestFetchFileRejectsInvalidDownload confirms a 200 download that fails
// ValidateFile is dropped and the previous good cache is served instead, so a
// truncated or host-less document never overwrites usable data.
func TestFetchFileRejectsInvalidDownload(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	body := "good"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	c, err := New(Config{Root: t.TempDir(), HTTPClient: &http.Client{Transport: testTransport{handler}}, Clock: func() time.Time { return now }, MaxRetries: 0, Sleep: func(time.Duration) {}})
	if err != nil {
		t.Fatal(err)
	}
	// Reject anything containing "bad".
	validate := func(path string) error {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if string(b) == "bad" {
			return errors.New("invalid document")
		}
		return nil
	}
	req := Request{Source: "reject", URL: "https://synthetic.invalid/feed", SchemaVersion: 1, ValidateFile: validate}

	path, _, err := c.FetchFile(context.Background(), req)
	if err != nil {
		t.Fatalf("prime: %v", err)
	}
	// Next refresh returns an invalid body: the good cache must survive.
	body = "bad"
	served, fr, err := c.FetchFile(context.Background(), req)
	if err == nil {
		t.Fatalf("an invalid download must surface an error, got path %q", served)
	}
	if !fr.Available {
		t.Fatalf("the previous good cache must still be served: %+v", fr)
	}
	if got, _ := os.ReadFile(served); string(got) != "good" {
		t.Fatalf("served %q, want the retained good body", got)
	}
	if served != path {
		t.Fatalf("served path %q, want the cached blob %q", served, path)
	}
}

// TestValidateCalledOncePerFetch pins the parse-once invariant the offline
// cache relies on for its memory budget: on every path that serves data,
// Request.Validate (a full parse) runs exactly once. In particular a refresh
// that replaces the blob (200 with an existing cache) must parse only the new
// body, never the superseded blob — the regression that deferring the existing
// blob's validation fixes.
func TestValidateCalledOncePerFetch(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var mode string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "down":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "304":
			w.Header().Set("ETag", "tag")
			if r.Header.Get("If-None-Match") == "tag" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			_, _ = w.Write([]byte("feed-body"))
		default: // "200": always a fresh body, no validator header
			_, _ = w.Write([]byte("feed-body"))
		}
	})

	for _, tc := range []struct {
		name       string
		primeMode  string
		probeMode  string
		wantNotMod bool
		wantErr    bool
	}{
		{"fresh 200 refresh over existing cache", "200", "200", false, false},
		{"304 serves cached blob", "304", "304", true, false},
		{"cache fallback after failed refresh", "200", "down", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			count := 0
			c, err := New(Config{Root: t.TempDir(), HTTPClient: &http.Client{Transport: testTransport{handler}}, Clock: func() time.Time { return now }, MaxRetries: 0, Sleep: func(time.Duration) {}})
			if err != nil {
				t.Fatal(err)
			}
			req := Request{Source: "synthetic", URL: "https://synthetic.invalid/feed", SchemaVersion: 1, Validate: func([]byte) error {
				count++
				return nil
			}}

			mode = tc.primeMode
			if _, err := c.Fetch(context.Background(), req); err != nil {
				t.Fatalf("prime: %v", err)
			}
			count = 0 // only count the probe fetch below

			mode = tc.probeMode
			res, err := c.Fetch(context.Background(), req)
			if tc.wantErr && err == nil {
				t.Fatalf("expected a refresh error, got %+v", res)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.NotModified != tc.wantNotMod {
				t.Fatalf("NotModified=%v, want %v", res.NotModified, tc.wantNotMod)
			}
			if string(res.Data) != "feed-body" {
				t.Fatalf("served data %q, want feed-body", res.Data)
			}
			if count != 1 {
				t.Fatalf("Validate ran %d times on the %s path, want exactly 1", count, tc.probeMode)
			}
		})
	}
}

// TestCorrupt304BlobNotServed confirms the fail-closed rule for a cached blob
// that passes its checksum but no longer parses: when the server answers the
// conditional request with 304, the deferred validation catches it, the blob is
// removed, and HFAI reports the source unavailable rather than serving
// unvalidated data (docs/architecture.md §Offline cache).
func TestCorrupt304BlobNotServed(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	reject := false
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "tag")
		if r.Header.Get("If-None-Match") == "tag" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write([]byte("feed-body"))
	})
	c, err := New(Config{Root: t.TempDir(), HTTPClient: &http.Client{Transport: testTransport{handler}}, Clock: func() time.Time { return now }, MaxRetries: 0, Sleep: func(time.Duration) {}})
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Source: "synthetic", URL: "https://synthetic.invalid/feed", SchemaVersion: 1, Validate: func([]byte) error {
		if reject {
			return errors.New("synthetic: blob no longer parses")
		}
		return nil
	}}

	// Prime: validation passes, so a good blob is stored with its checksum.
	if _, err := c.Fetch(context.Background(), req); err != nil {
		t.Fatalf("prime: %v", err)
	}

	// The on-disk bytes are intact (the checksum still matches) but the parse
	// now rejects them. The 304 path must not serve them.
	reject = true
	res, err := c.Fetch(context.Background(), req)
	if err == nil {
		t.Fatalf("a cached blob that fails validation on a 304 must not be served: %+v", res)
	}
	if res.Freshness.Available || res.NotModified || len(res.Data) != 0 {
		t.Fatalf("corrupt 304 blob must not be served: %+v", res)
	}
	if _, serr := os.Stat(c.blobPath(req)); !os.IsNotExist(serr) {
		t.Fatalf("corrupt blob must be removed from the cache, stat err=%v", serr)
	}
}

// SYNTHETIC responses exercise cache identity and failure handling.
func TestCacheIdentityAndFailures(t *testing.T) {
	calls := 0
	fail := false
	c, err := New(Config{Root: t.TempDir(), MaxRetries: 2, Backoff: func(int) time.Duration { return time.Nanosecond }, Sleep: func(time.Duration) {}, HTTPClient: &http.Client{Transport: testTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("If-None-Match") != "" {
			t.Error("unexpected validator")
		}
		if fail {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("ETag", "tag")
		_, _ = w.Write([]byte("data"))
	})}}})
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Source: "synthetic", URL: "https://synthetic.invalid/one", SchemaVersion: 1}
	if _, err = c.Fetch(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	req.URL = "https://synthetic.invalid/two"
	fail = true
	calls = 0
	result, err := c.Fetch(context.Background(), req)
	if err == nil || result.Freshness.Available || calls != 3 {
		t.Fatalf("mismatch/failure: %+v %v calls=%d", result, err, calls)
	}
	fail = false
	if _, err = c.Fetch(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(c.blobPath(req), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err = c.Fetch(context.Background(), req)
	if err != nil || string(result.Data) != "data" {
		t.Fatalf("refetch: %+v %v", result, err)
	}
}

func TestAPIKeyRedirectPolicy(t *testing.T) {
	var received string
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received = r.Header.Get("apiKey") }))
	defer destination.Close()
	var origin *httptest.Server
	origin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/result", http.StatusFound)
		case "/other":
			http.Redirect(w, r, destination.URL, http.StatusFound)
		default:
			received = r.Header.Get("apiKey")
		}
	}))
	defer origin.Close()
	called := 0
	client := origin.Client()
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error { called++; return nil }
	c, err := New(Config{Root: t.TempDir(), HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, want string }{{"/same", "synthetic-key"}, {"/other", ""}} {
		received = "unset"
		_, _, err := c.GetOnceWithHeaders(context.Background(), "synthetic", origin.URL+tc.path, 0, map[string]string{"apiKey": "synthetic-key"})
		if err != nil || received != tc.want {
			t.Fatalf("%s: received %q, error %v", tc.path, received, err)
		}
	}
	if called != 2 {
		t.Fatalf("caller redirect policy called %d times", called)
	}
	stop := errors.New("redirect rejected")
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return stop }
	c, err = New(Config{Root: t.TempDir(), HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = c.GetOnceWithHeaders(context.Background(), "synthetic", origin.URL+"/same", 0, map[string]string{"apiKey": "synthetic-key"})
	if !errors.Is(err, stop) {
		t.Fatalf("caller rejection: %v", err)
	}
}
