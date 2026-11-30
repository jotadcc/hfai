package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/distro"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

// denylist mirrors the profanity/insult denylist already used by
// internal/render and internal/score tests (docs/scoring.md §Verdict and
// output language rule), reused here rather than re-spelling the words.
var denylist = []string{"f#ck", "f*ck", "fuck", "fck", "sh*t", "sh#t", "shit", "crap", "damn", "bitch", "asshole", "idiot", "stupid", "dumb", "screwed"}

// assertClean fails the test if s looks like a panic/stack trace, a raw
// pointer dump, or contains a denylisted word. It is run against every
// stdout+stderr pair produced by a failure path in this file.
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

// riskScoreDigitsRe matches a numeric "Risk score: 42"-shaped line, proving
// an unavailable outcome never printed a digit-valued score, not just that
// it avoided the literal "/ 100" substring.
var riskScoreDigitsRe = regexp.MustCompile(`Risk score:\s*\d+`)

// scoreOutOf100Re matches a bare "<digits> / 100" regardless of spacing, the
// shape a numeric score takes elsewhere in the same output.
var scoreOutOf100Re = regexp.MustCompile(`\b\d+ ?/ ?100\b`)

// assertNoNumericScore fails the test if out contains anything that looks
// like a numeric risk score.
func assertNoNumericScore(t *testing.T, out string) {
	t.Helper()
	if riskScoreDigitsRe.MatchString(out) {
		t.Fatalf("stdout %q contains a numeric Risk score", out)
	}
	if scoreOutOf100Re.MatchString(out) {
		t.Fatalf("stdout %q contains a score-like \"N / 100\" pattern", out)
	}
}

// ubuntuNobleInventory is a synthetic, minimal Ubuntu 24.04 inventory used as
// a stand-in "real host" for tests that exercise the real feeds pipeline.
var ubuntuNobleInventory = inventory.Inventory{
	Release: system.OSRelease{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble"},
	Arch:    "amd64",
	Kernel:  system.KernelInfo{Running: "6.8.0-9-generic"},
}

// withTestEnv points every XDG location this binary writes to at fresh temp
// directories, so no test here ever touches a real cache or state directory.
func withTestEnv(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
}

// --- Scenario: unsupported distro / arch (exit 2) ---------------------------

// TestUnsupportedDistroExitsCleanly drives run() with collect stubbed to
// return the same *system.UnsupportedError Detect would produce for a range
// of unsupported releases, confirming exit 2, a message naming the detected
// distro/version and the only supported release, and an empty stdout (no
// partial score output leaks out on this path).
func TestUnsupportedDistroExitsCleanly(t *testing.T) {
	withTestEnv(t)
	oldCollect, oldFeeds := collect, buildFeeds
	defer func() { collect, buildFeeds = oldCollect, oldFeeds }()
	buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
		t.Fatal("buildFeeds must not run when inventory detection already failed")
		return correlate.FeedSet{}, nil
	}

	for _, tc := range []struct {
		name    string
		release system.OSRelease
	}{
		{"debian 12", system.OSRelease{ID: "debian", VersionID: "12"}},
		{"ubuntu 22.04", system.OSRelease{ID: "ubuntu", VersionID: "22.04"}},
		{"ubuntu 26.04", system.OSRelease{ID: "ubuntu", VersionID: "26.04"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
				return inventory.Inventory{}, fmt.Errorf("inventory: detect system: %w", &system.UnsupportedError{Release: tc.release})
			}
			var out, stderr bytes.Buffer
			code := run(nil, &out, &stderr)
			if code != 2 {
				t.Fatalf("code = %d, want 2; stderr = %q", code, stderr.String())
			}
			if out.Len() != 0 {
				t.Fatalf("stdout must stay empty on an inventory failure, got %q", out.String())
			}
			if !strings.Contains(stderr.String(), tc.release.ID) || !strings.Contains(stderr.String(), tc.release.VersionID) {
				t.Fatalf("stderr %q does not name the detected distro/version", stderr.String())
			}
			if !strings.Contains(stderr.String(), "ubuntu 24.04 (noble)") {
				t.Fatalf("stderr %q does not name a supported release", stderr.String())
			}
			assertClean(t, out.String()+stderr.String())
		})
	}
}

// TestUnsupportedArchitectureExitsCleanly covers the arch half of the same
// documented failure: an architecture outside amd64/arm64 fails closed with a
// clean exit-2 message, not a panic.
func TestUnsupportedArchitectureExitsCleanly(t *testing.T) {
	withTestEnv(t)
	oldCollect := collect
	defer func() { collect = oldCollect }()
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		return inventory.Inventory{}, fmt.Errorf("inventory: detect system: %w", fmt.Errorf("system: unsupported architecture %q", "riscv64"))
	}
	var out, stderr bytes.Buffer
	if code := run(nil, &out, &stderr); code != 2 {
		t.Fatalf("code = %d, want 2; stderr = %q", code, stderr.String())
	}
	if out.Len() != 0 {
		t.Fatalf("stdout must stay empty, got %q", out.String())
	}
	if !strings.Contains(stderr.String(), "riscv64") {
		t.Fatalf("stderr %q does not name the unsupported architecture", stderr.String())
	}
	assertClean(t, out.String()+stderr.String())
}

// --- Scenario: unparseable dpkg-query output (exit 2) ------------------------

// TestDpkgFailuresExitCleanly drives run() with collect stubbed to return the
// same wrapped errors inventory.Collect would produce for a battery of
// dpkg-query failures (missing binary, garbage/truncated output), confirming
// a clean exit-2 message rather than a raw Go error dump or a panic.
func TestDpkgFailuresExitCleanly(t *testing.T) {
	withTestEnv(t)
	oldCollect, oldFeeds := collect, buildFeeds
	defer func() { collect, buildFeeds = oldCollect, oldFeeds }()
	buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
		t.Fatal("buildFeeds must not run when inventory detection already failed")
		return correlate.FeedSet{}, nil
	}

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"dpkg-query binary missing", fmt.Errorf("inventory: collect packages: %w", fmt.Errorf("dpkg: query installed packages: %w", &exec.Error{Name: "dpkg-query", Err: exec.ErrNotFound}))},
		{"garbage dpkg-query output", fmt.Errorf("inventory: collect packages: %w", errors.New("dpkg: line 42: expected 6 fields, got 2"))},
		{"empty dpkg-query output with a half-written row", fmt.Errorf("inventory: collect packages: %w", errors.New("dpkg: package <unknown> line 7: missing required field"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
				return inventory.Inventory{}, tc.err
			}
			var out, stderr bytes.Buffer
			code := run(nil, &out, &stderr)
			if code != 2 {
				t.Fatalf("code = %d, want 2; stderr = %q", code, stderr.String())
			}
			if out.Len() != 0 {
				t.Fatalf("stdout must stay empty, got %q", out.String())
			}
			if !strings.Contains(stderr.String(), "system/inventory detection failed") {
				t.Fatalf("stderr %q missing the expected prefix", stderr.String())
			}
			assertClean(t, out.String()+stderr.String())
		})
	}
}

// --- Scenario: no network, no cache (fresh container) -----------------------

// alwaysFailTransport fails every request with a dial-style error, standing
// in for a host with no network connectivity at all.
type alwaysFailTransport struct{}

func (alwaysFailTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("synthetic: dial tcp: no network")
}

// withCacheConfig points the real buildFeeds's cache at a fresh temp root and
// a given HTTP client/retry policy, restoring the original on cleanup. This
// is the minimal seam cmd/hfai needs to exercise the real feeds.Client +
// cache.Cache pipeline against a synthetic transport.
func withCacheConfig(t *testing.T, httpClient *http.Client) {
	t.Helper()
	old := cacheConfig
	t.Cleanup(func() { cacheConfig = old })
	cacheConfig = cache.Config{
		HTTPClient:     httpClient,
		RequestTimeout: 150 * time.Millisecond,
		MaxRetries:     0,
		Sleep:          func(time.Duration) {},
	}
}

// TestFreshContainerNoNetworkNoCache wires a stubbed collect (a synthetic
// Ubuntu 24.04 inventory) to the REAL buildFeeds, with an HTTP transport that
// always fails to dial and an empty, fresh XDG_CACHE_HOME: exactly the
// "fresh container" scenario from docs/backlog.md #12. It must exit 3 with
// the documented "could not assess" / "not available" verdict text, never a
// panic and never a numeric score.
func TestFreshContainerNoNetworkNoCache(t *testing.T) {
	withTestEnv(t)
	withCacheConfig(t, &http.Client{Transport: alwaysFailTransport{}})
	oldCollect := collect
	defer func() { collect = oldCollect }()
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		return ubuntuNobleInventory, nil
	}

	var out, stderr bytes.Buffer
	code := run(nil, &out, &stderr)
	if code != 3 {
		t.Fatalf("code = %d, want 3; stdout = %q stderr = %q", code, out.String(), stderr.String())
	}
	if !strings.Contains(out.String(), "not available") {
		t.Fatalf("stdout %q missing the unavailable verdict text", out.String())
	}
	if !strings.Contains(out.String(), "Could not assess") {
		t.Fatalf("stdout %q missing the coverage-gap section", out.String())
	}
	assertNoNumericScore(t, out.String())
	assertClean(t, out.String()+stderr.String())
}

// --- Scenario: feeds down, real HTTP stack (exit 3) --------------------------

// redirectTransport rewrites every outgoing request to point at a local
// address (an httptest.Server's real listener) regardless of the request's
// original host, so the real net/http client/transport/timeout machinery
// runs against a local server instead of the network.
type redirectTransport struct{ addr string }

func (rt redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = "http"
	clone.URL.Host = rt.addr
	clone.Host = rt.addr
	return http.DefaultTransport.RoundTrip(clone)
}

// TestFeedsDownRealHTTPStackExitsUnavailable drives run() with the REAL
// buildFeeds/feeds.Client/cache.Cache pipeline pointed at a real local
// httptest.Server (via redirectTransport, so the actual net/http
// dial/timeout/retry code runs, not just a fake in-process RoundTripper) that
// answers every request with a failure. Each subtest exercises a different
// failure shape a real feed origin could present. With no cache at all, the
// outcome must be exit 3 with the documented unavailable verdict, never a
// panic and never a clean/zero score.
func TestFeedsDownRealHTTPStackExitsUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"500s on everything", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) }},
		{"503s on everything", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }},
		{"429s on everything", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }},
		{"200 with an invalid body", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("not a valid feed document, just garbage"))
		}},
		{"hangs past the request timeout", func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withTestEnv(t)
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			withCacheConfig(t, &http.Client{Transport: redirectTransport{addr: srv.Listener.Addr().String()}})
			oldCollect := collect
			defer func() { collect = oldCollect }()
			collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
				return ubuntuNobleInventory, nil
			}

			var out, stderr bytes.Buffer
			code := run(nil, &out, &stderr)
			if code != 3 {
				t.Fatalf("code = %d, want 3; stdout = %q stderr = %q", code, out.String(), stderr.String())
			}
			if !strings.Contains(out.String(), "Risk score: not available") {
				t.Fatalf("stdout %q missing the unavailable verdict text", out.String())
			}
			assertNoNumericScore(t, out.String())
			assertClean(t, out.String()+stderr.String())
		})
	}
}

// --- Exit-code table (consolidation) ----------------------------------------

// TestExitCodeTable is a single consolidated table proving every documented
// exit code (docs/architecture.md §Exit codes) is reachable through run():
// 0 scored, 1 usage, 2 inventory, 3 unavailable, 4 internal error. Individual
// flag-parsing and pipeline edge cases already have dedicated coverage in
// main_test.go; this test only confirms the code-to-outcome mapping itself,
// without re-deriving every path that can reach each code.
func TestExitCodeTable(t *testing.T) {
	withTestEnv(t)
	oldCollect, oldFeeds := collect, buildFeeds
	defer func() { collect, buildFeeds = oldCollect, oldFeeds }()

	for _, tc := range []struct {
		name string
		args []string
		code int
	}{
		{"0: scan completes and scores", nil, 0},
		{"1: usage error", []string{"--not-a-flag"}, 1},
		{"2: inventory detection failed", nil, 2},
		{"3: assessment unavailable", nil, 3},
		{"4: unexpected internal error", nil, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			switch tc.code {
			case 2:
				collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
					return inventory.Inventory{}, fmt.Errorf("inventory: detect system: %w", &system.UnsupportedError{Release: system.OSRelease{ID: "debian", VersionID: "12"}})
				}
			default:
				collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
					return inventory.Inventory{}, nil
				}
			}
			switch tc.code {
			case 3:
				buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
					return correlate.FeedSet{OSV: correlate.SourceStatus{Reason: "unavailable, no usable cache"}, OVAL: correlate.SourceStatus{Reason: "unavailable, no usable cache"}}, nil
				}
			case 4:
				buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
					return correlate.FeedSet{}, errors.New("synthetic: internal failure opening the cache")
				}
			default:
				buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
					return correlate.FeedSet{OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true}}, nil
				}
			}
			var out, stderr bytes.Buffer
			code := run(tc.args, &out, &stderr)
			if code != tc.code {
				t.Fatalf("code = %d, want %d; stdout = %q stderr = %q", code, tc.code, out.String(), stderr.String())
			}
			assertClean(t, out.String()+stderr.String())
		})
	}
}

// --- Real-binary smoke test --------------------------------------------------

// hostOSRelease reads /etc/os-release for the real-binary smoke test's skip
// decision; it is deliberately separate from internal/system's parser so the
// test exercises no production code path, only a skip/run decision.
func hostOSRelease(t *testing.T) (id, versionID, codename string) {
	t.Helper()
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "", "", ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			versionID = v
		case "VERSION_CODENAME":
			codename = v
		}
	}
	return id, versionID, codename
}

// TestRealBinarySmokeNonUbuntuSupported builds the actual hfai binary and
// executes it for real (no stubs at all) with HOME/XDG_* pointed at fresh temp
// directories. On a host whose release is not in the registry — expected to be
// true for most CI runners — system.Detect must reject it, so the real binary
// should exit 2 with the documented clean message and write nothing to stdout.
// On any supported registry release (Ubuntu or Debian) the test is skipped with
// a stated reason, since this binary would then proceed into the real
// feeds/dpkg pipeline, which this test is not set up to sandbox.
func TestRealBinarySmokeNonUbuntuSupported(t *testing.T) {
	id, versionID, codename := hostOSRelease(t)
	if rel, ok := distro.Lookup(id, versionID, codename); ok && !rel.Rejected {
		t.Skipf("host is a supported release (%s %s): the real binary would proceed into the live feeds/dpkg pipeline, which this test does not sandbox", id, versionID)
	}

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(t.TempDir(), "hfai-smoke-test-binary")
	build := exec.Command("go", "build", "-o", binPath, "./cmd/hfai")
	build.Dir = repoRoot
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	home, cacheHome, stateHome := t.TempDir(), t.TempDir(), t.TempDir()
	cmd := exec.Command(binPath)
	cmd.Env = []string{
		"HOME=" + home,
		"XDG_CACHE_HOME=" + cacheHome,
		"XDG_STATE_HOME=" + stateHome,
		"PATH=/usr/bin:/bin",
	}
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	runErr := cmd.Run()

	var exitErr *exec.ExitError
	if !errors.As(runErr, &exitErr) {
		t.Fatalf("expected the binary to exit non-zero with an *exec.ExitError, got %v (stdout=%q stderr=%q)", runErr, out.String(), stderr.String())
	}
	if exitErr.ExitCode() != 2 {
		t.Fatalf("exit code = %d, want 2; stdout = %q stderr = %q", exitErr.ExitCode(), out.String(), stderr.String())
	}
	if out.Len() != 0 {
		t.Fatalf("stdout must stay empty, got %q", out.String())
	}
	if !strings.Contains(stderr.String(), "ubuntu 24.04 (noble)") {
		t.Fatalf("stderr %q missing the documented clean message", stderr.String())
	}
	assertClean(t, out.String()+stderr.String())
}
