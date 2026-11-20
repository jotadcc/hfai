package cache

import (
	"context"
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
