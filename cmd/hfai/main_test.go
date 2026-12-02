package main

import (
	"bytes"
	"context"
	"errors"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/scanstore"
	"github.com/jotadcc/hfai/internal/score"
	"github.com/jotadcc/hfai/internal/share"
	"github.com/jotadcc/hfai/internal/system"
)

func TestRun(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	old, oldFeeds := collect, buildFeeds
	defer func() { collect, buildFeeds = old, oldFeeds }()
	buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
		return correlate.FeedSet{OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true},
			Freshness: []correlate.FeedFreshness{{Source: "osv", FetchedAt: "2026-11-19T00:00:00Z"}, {Source: "oval", FetchedAt: "2026-11-19T00:00:00Z"}}}, nil
	}
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		return inventory.Inventory{}, nil
	}
	tests := []struct {
		args []string
		code int
		text string
	}{
		{[]string{"--help"}, 0, "--recent"}, {[]string{"-h"}, 0, "share"}, {[]string{"--version"}, 0, "dev"}, {[]string{"-version"}, 0, "unknown"},
		{[]string{"--bad"}, 1, "Usage:"}, {[]string{"other"}, 1, "Usage:"}, {[]string{"--recent", "0d"}, 1, "Usage:"}, {[]string{"--recent", "7w"}, 1, "Usage:"}, {[]string{"--recent"}, 1, "Usage:"},
		{nil, 0, "Risk score:"}, {[]string{"scan", "--recent", "7d"}, 0, "Findings disclosed in the last 7d"}, {[]string{"--recent", "3h"}, 0, "last 3h"},
		{[]string{"share", "--bad"}, 1, "Usage:"}, {[]string{"share", "--recent", "7d"}, 1, "Usage:"}, {[]string{"--rescan"}, 1, "Usage:"}, {[]string{"-o", "x.png"}, 1, "Usage:"}, {[]string{"share", "-o"}, 1, "Usage:"},
		// The -o/--output separate form must not swallow the next flag as a path.
		{[]string{"share", "-o", "--rescan"}, 1, "Usage:"}, {[]string{"share", "--output", "-x"}, 1, "Usage:"},
	}
	for _, tt := range tests {
		var out, stderr bytes.Buffer
		code := run(tt.args, &out, &stderr)
		if code != tt.code || !strings.Contains(out.String()+stderr.String(), tt.text) {
			t.Errorf("%v: code %d stdout %q stderr %q", tt.args, code, out.String(), stderr.String())
		}
	}
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		return inventory.Inventory{}, &system.UnsupportedError{Release: system.OSRelease{ID: "debian", VersionID: "synthetic"}}
	}
	var out, stderr bytes.Buffer
	if code := run(nil, &out, &stderr); code != 2 || !strings.Contains(stderr.String(), "ubuntu 24.04 (noble)") {
		t.Fatalf("code %d: %s", code, stderr.String())
	}
}

func TestRecentCommandRouting(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	old := collect
	oldFeeds := buildFeeds
	defer func() { collect, buildFeeds = old, oldFeeds }()
	buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
		return correlate.FeedSet{OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true},
			Freshness: []correlate.FeedFreshness{{Source: "osv", FetchedAt: "2026-11-19T00:00:00Z"}, {Source: "oval", FetchedAt: "2026-11-19T00:00:00Z"}}}, nil
	}
	for _, tt := range []struct {
		name        string
		args        []string
		code, calls int
	}{
		{"explicit scan", []string{"scan", "--recent", "7d"}, 0, 1},
		{"default scan", []string{"--recent", "7d"}, 0, 1},
		{"equals", []string{"--recent=7d"}, 0, 1},
		{"share", []string{"share", "--recent", "7d"}, 1, 0},
		{"share equals", []string{"share", "--recent=7d"}, 1, 0},
		{"invalid equals", []string{"--recent=0d"}, 1, 0},
		{"empty equals", []string{"--recent="}, 1, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
				calls++
				return inventory.Inventory{}, nil
			}
			var out, stderr bytes.Buffer
			if code := run(tt.args, &out, &stderr); code != tt.code || calls != tt.calls {
				t.Fatalf("code = %d, collect calls = %d, stderr = %q", code, calls, stderr.String())
			}
			if strings.Contains(stderr.String(), "(exit 4)") {
				t.Fatalf("unexpected exit text: %q", stderr.String())
			}
		})
	}
}

// The --tracker-cross-check flag is a scan-only opt-in: it reaches buildFeeds
// as true only for scan (default or explicit), is rejected for share, and
// defaults to false when absent. Behaviour is otherwise unchanged.
func TestTrackerCrossCheckFlag(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	oldCollect, oldFeeds := collect, buildFeeds
	defer func() { collect, buildFeeds = oldCollect, oldFeeds }()
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		return inventory.Inventory{}, nil
	}
	var gotCrossCheck bool
	buildFeeds = func(_ context.Context, _ inventory.Inventory, crossCheck bool) (correlate.FeedSet, error) {
		gotCrossCheck = crossCheck
		return correlate.FeedSet{OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true}}, nil
	}
	for _, tt := range []struct {
		name string
		args []string
		code int
		want bool // expected crossCheck passed to buildFeeds
	}{
		{"default off", nil, 0, false},
		{"scan default off", []string{"scan"}, 0, false},
		{"explicit on", []string{"--tracker-cross-check"}, 0, true},
		{"scan explicit on", []string{"scan", "--tracker-cross-check"}, 0, true},
		{"on with recent", []string{"--tracker-cross-check", "--recent=7d"}, 0, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			gotCrossCheck = false
			var out, stderr bytes.Buffer
			if code := run(tt.args, &out, &stderr); code != tt.code {
				t.Fatalf("code = %d, want %d, stderr %q", code, tt.code, stderr.String())
			}
			if gotCrossCheck != tt.want {
				t.Fatalf("buildFeeds cross-check = %v, want %v", gotCrossCheck, tt.want)
			}
		})
	}

	// The flag is scan-only: share must reject it before any pipeline runs.
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		t.Fatal("share --tracker-cross-check must be rejected before collect")
		return inventory.Inventory{}, nil
	}
	var out, stderr bytes.Buffer
	if code := run([]string{"share", "--tracker-cross-check"}, &out, &stderr); code != 1 || !strings.Contains(stderr.String(), "Usage:") {
		t.Fatalf("share --tracker-cross-check: code %d, stderr %q", code, stderr.String())
	}
	// Help text documents the opt-in flag.
	out.Reset()
	if code := run([]string{"--help"}, &out, &stderr); code != 0 || !strings.Contains(out.String(), "--tracker-cross-check") {
		t.Fatalf("help: code %d missing flag, out %q", code, out.String())
	}
}

// An unavailable assessment prints no score and exits 3; a feeds error exits 4.
func TestScanExitCodes(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	oldCollect, oldFeeds := collect, buildFeeds
	defer func() { collect, buildFeeds = oldCollect, oldFeeds }()
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		return inventory.Inventory{}, nil
	}

	buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
		return correlate.FeedSet{OSV: correlate.SourceStatus{Reason: "unavailable, no usable cache"}, OVAL: correlate.SourceStatus{Reason: "unavailable, no usable cache"}}, nil
	}
	var out, stderr bytes.Buffer
	if code := run(nil, &out, &stderr); code != 3 || !strings.Contains(out.String(), "Risk score: not available") || strings.Contains(out.String(), "/ 100") {
		t.Fatalf("unavailable: code %d out %q", code, out.String())
	}

	buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
		return correlate.FeedSet{}, errors.New("cache directory not writable")
	}
	out.Reset()
	stderr.Reset()
	if code := run(nil, &out, &stderr); code != 4 || !strings.Contains(stderr.String(), "feeds:") {
		t.Fatalf("feeds error: code %d stderr %q", code, stderr.String())
	}
}

func TestNoColorOutput(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	if useColor() {
		t.Fatal("NO_COLOR must disable color")
	}
	t.Setenv("COLUMNS", "100")
	if terminalWidth() != 100 {
		t.Fatalf("width %d", terminalWidth())
	}
	t.Setenv("COLUMNS", "abc")
	if terminalWidth() != 80 {
		t.Fatalf("width %d", terminalWidth())
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestRecentDurationBounds(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	oldCollect, oldFeeds := collect, buildFeeds
	defer func() { collect, buildFeeds = oldCollect, oldFeeds }()
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		return inventory.Inventory{}, nil
	}
	buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
		return correlate.FeedSet{OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true}}, nil
	}
	for _, tc := range []struct {
		arg  string
		code int
	}{{"106751d", 0}, {"106752d", 1}, {"2562047h", 0}, {"2562048h", 1}} {
		var out, err bytes.Buffer
		if code := run([]string{"--recent=" + tc.arg}, &out, &err); code != tc.code {
			t.Errorf("%s: %d %s", tc.arg, code, err.String())
		}
	}
}

// Scan data in this test is synthetic.
func TestScanWriterAndSummaryFilter(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	oldCollect, oldFeeds := collect, buildFeeds
	defer func() { collect, buildFeeds = oldCollect, oldFeeds }()
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		return inventory.Inventory{Packages: []dpkg.ResolvedPackage{{BinaryPackage: "sample", BinaryVersion: "1.0", SourcePackage: "sample", SourceVersion: "1.0"}}}, nil
	}
	buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
		return correlate.FeedSet{OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true}, Advisories: map[string][]correlate.Advisory{"sample": {{CVE: "CVE-SYNTHETIC-0001", SourcePackage: "sample", Status: "needed", Source: "osv"}}}}, nil
	}
	var err bytes.Buffer
	if code := run(nil, failingWriter{}, &err); code != 4 || !strings.Contains(err.String(), "write summary") {
		t.Fatalf("%d %s", code, err.String())
	}
	var all, recent bytes.Buffer
	run(nil, &all, &err)
	run([]string{"--recent=7d"}, &recent, &err)
	a, _, _ := strings.Cut(all.String(), "\nFindings")
	b, _, _ := strings.Cut(recent.String(), "\nFindings")
	if !strings.Contains(all.String(), "CVE-SYNTHETIC-0001") || !strings.Contains(recent.String(), "Findings disclosed") {
		t.Fatal("missing findings list")
	}
	if a != b {
		t.Fatalf("summary changed:\n%s\n%s", a, b)
	}
}

// The advisory and package here are synthetic.
func TestPartialFeedUnavailable(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	oldCollect, oldFeeds := collect, buildFeeds
	defer func() { collect, buildFeeds = oldCollect, oldFeeds }()
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		return inventory.Inventory{Packages: []dpkg.ResolvedPackage{{SourcePackage: "sample", SourceVersion: "1.0"}}}, nil
	}
	buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
		return correlate.FeedSet{OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Reason: "unavailable"}, Advisories: map[string][]correlate.Advisory{"sample": {{CVE: "CVE-SYNTHETIC-0001", SourcePackage: "sample", Status: "needed", Source: "osv"}}}}, nil
	}
	var out, err bytes.Buffer
	if code := run(nil, &out, &err); code != 3 || !strings.Contains(out.String(), "Risk score: not available") || strings.Contains(out.String(), "/ 100") || !strings.Contains(out.String(), "CVE-SYNTHETIC-0001") {
		t.Fatalf("code %d: %s %s", code, out.String(), err.String())
	}
}

// useSyntheticSharePipeline wires collect/buildFeeds/now to the same synthetic,
// assessable feeds as TestScanWriterAndSummaryFilter and returns a pointer to a
// collect call counter. The originals are restored on cleanup.
func useSyntheticSharePipeline(t *testing.T) *int {
	t.Helper()
	oldCollect, oldFeeds, oldNow := collect, buildFeeds, now
	t.Cleanup(func() { collect, buildFeeds, now = oldCollect, oldFeeds, oldNow })
	calls := new(int)
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		*calls++
		return inventory.Inventory{Packages: []dpkg.ResolvedPackage{{BinaryPackage: "sample", BinaryVersion: "1.0", SourcePackage: "sample", SourceVersion: "1.0"}}}, nil
	}
	buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
		return correlate.FeedSet{OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true}, Advisories: map[string][]correlate.Advisory{"sample": {{CVE: "CVE-SYNTHETIC-0001", SourcePackage: "sample", Status: "needed", Source: "osv"}}}}, nil
	}
	now = func() time.Time { return time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC) }
	return calls
}

// assertCard fails unless path decodes as a PNG of the fixed card dimensions.
func assertCard(t *testing.T, path string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open card: %v", err)
	}
	defer f.Close()
	cfg, err := png.DecodeConfig(f)
	if err != nil {
		t.Fatalf("decode card: %v", err)
	}
	if cfg.Width != share.Width || cfg.Height != share.Height {
		t.Fatalf("card is %dx%d, want %dx%d", cfg.Width, cfg.Height, share.Width, share.Height)
	}
}

func scanFilePath(t *testing.T) string {
	t.Helper()
	dir, err := scanstore.Dir()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "scan.json")
}

// With no stored scan the pipeline runs exactly once, the card is written, the
// path is printed, and the scan is persisted for next time.
func TestShareWithoutScanRunsPipelineAndSaves(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	calls := useSyntheticSharePipeline(t)
	out := filepath.Join(t.TempDir(), "card.png")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"share", "-o", out}, &stdout, &stderr); code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if *calls != 1 {
		t.Fatalf("collect calls = %d, want 1", *calls)
	}
	assertCard(t, out)
	if !strings.Contains(stdout.String(), out) {
		t.Fatalf("stdout %q missing path %q", stdout.String(), out)
	}
	if _, err := scanstore.Load(); err != nil {
		t.Fatalf("scan not saved: %v", err)
	}
}

// After a scan is stored, share reads it straight from disk: the pipeline must
// not run again for either output-flag spelling.
func TestShareUsesStoredScan(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	useSyntheticSharePipeline(t)
	var out, stderr bytes.Buffer
	if code := run(nil, &out, &stderr); code != 0 {
		t.Fatalf("seed scan: code %d, stderr %q", code, stderr.String())
	}
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		t.Fatal("collect must not run with a stored scan")
		return inventory.Inventory{}, nil
	}
	buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
		t.Fatal("buildFeeds must not run with a stored scan")
		return correlate.FeedSet{}, nil
	}
	for _, p := range []string{filepath.Join(t.TempDir(), "a.png"), filepath.Join(t.TempDir(), "b.png")} {
		arg := "-o"
		args := []string{"share", arg, p}
		if strings.HasSuffix(p, "b.png") {
			args = []string{"share", "--output=" + p}
		}
		out.Reset()
		stderr.Reset()
		if code := run(args, &out, &stderr); code != 0 {
			t.Fatalf("%v: code %d, stderr %q", args, code, stderr.String())
		}
		assertCard(t, p)
	}
}

// --rescan ignores the stored scan and re-runs the pipeline.
func TestShareRescan(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	calls := useSyntheticSharePipeline(t)
	var out, stderr bytes.Buffer
	if code := run(nil, &out, &stderr); code != 0 {
		t.Fatalf("seed scan: code %d, stderr %q", code, stderr.String())
	}
	before := *calls
	p := filepath.Join(t.TempDir(), "card.png")
	if code := run([]string{"share", "--rescan", "-o", p}, &out, &stderr); code != 0 {
		t.Fatalf("rescan: code %d, stderr %q", code, stderr.String())
	}
	if *calls != before+1 {
		t.Fatalf("collect calls = %d, want %d (pipeline must re-run)", *calls, before+1)
	}
	assertCard(t, p)
}

// A corrupt stored scan is reported on stderr, then a fresh scan is run and the
// card is still written.
func TestShareCorruptStore(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	calls := useSyntheticSharePipeline(t)
	dir, err := scanstore.Dir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scanFilePath(t), []byte("this is not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "card.png")
	var out, stderr bytes.Buffer
	if code := run([]string{"share", "-o", p}, &out, &stderr); code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "unreadable") {
		t.Fatalf("stderr %q does not report the corrupt store", stderr.String())
	}
	if *calls != 1 {
		t.Fatalf("collect calls = %d, want 1 (fresh scan)", *calls)
	}
	assertCard(t, p)
}

// Unavailable feeds still produce a card, and share exits 3 like scan.
func TestShareUnavailable(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	oldCollect, oldFeeds := collect, buildFeeds
	defer func() { collect, buildFeeds = oldCollect, oldFeeds }()
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		return inventory.Inventory{}, nil
	}
	buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
		return correlate.FeedSet{OSV: correlate.SourceStatus{Reason: "unavailable, no usable cache"}, OVAL: correlate.SourceStatus{Reason: "unavailable, no usable cache"}}, nil
	}
	p := filepath.Join(t.TempDir(), "card.png")
	var out, stderr bytes.Buffer
	if code := run([]string{"share", "-o", p}, &out, &stderr); code != 3 {
		t.Fatalf("code %d, want 3, stderr %q", code, stderr.String())
	}
	assertCard(t, p)
}

// The stored scan holds only a card-sized result, never the host inventory or
// per-CVE detail: a non-clean finding with a distinctive package name and CVE
// id must leave neither in the persisted JSON, and the card still renders at the
// fixed dimensions.
func TestShareCardHasNoHostData(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	oldCollect, oldFeeds, oldNow := collect, buildFeeds, now
	defer func() { collect, buildFeeds, now = oldCollect, oldFeeds, oldNow }()
	const pkg, cve = "zzhostonlypkgdistinct", "CVE-ZZSYNTH-9999"
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		return inventory.Inventory{Packages: []dpkg.ResolvedPackage{{BinaryPackage: pkg, BinaryVersion: "2.0", SourcePackage: pkg, SourceVersion: "2.0"}}}, nil
	}
	buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
		// A "needed" advisory is a real, non-clean finding, so the package and
		// CVE flow into Explain/Components/Actions before Save strips them.
		return correlate.FeedSet{OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true}, Advisories: map[string][]correlate.Advisory{pkg: {{CVE: cve, SourcePackage: pkg, Status: "needed", Source: "osv", Priority: "high"}}}}, nil
	}
	now = func() time.Time { return time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC) }
	p := filepath.Join(t.TempDir(), "card.png")
	var out, stderr bytes.Buffer
	if code := run([]string{"share", "-o", p}, &out, &stderr); code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	assertCard(t, p)
	data, err := os.ReadFile(scanFilePath(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{pkg, cve} {
		if strings.Contains(string(data), s) {
			t.Fatalf("stored scan leaks %q:\n%s", s, data)
		}
	}
}

// share writes exactly one file to the output directory: the card, with no
// leftover temporary file.
func TestShareWritesOnlyTheCard(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	useSyntheticSharePipeline(t)
	outDir := t.TempDir()
	p := filepath.Join(outDir, "card.png")
	var out, stderr bytes.Buffer
	if code := run([]string{"share", "-o", p}, &out, &stderr); code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "card.png" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("output dir has %v, want just card.png", names)
	}
}

// seedStoredScan writes a minimal valid scan with the given RunAt, so tests can
// exercise the stored-scan path without running the pipeline.
func seedStoredScan(t *testing.T, runAt string) {
	t.Helper()
	sc := scanstore.Scan{RunAt: runAt, HFAIVersion: "dev", Result: score.Result{Score: 10, Level: "LOW", Confidence: "HIGH"}}
	if err := scanstore.Save(sc); err != nil {
		t.Fatal(err)
	}
}

// safeOutputTarget refuses to overwrite anything but a new file or a prior PNG.
func TestSafeOutputTarget(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	scanPath := scanFilePath(t)
	if err := os.MkdirAll(filepath.Dir(scanPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scanPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pngFile := write("old-card.png", append([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, 0, 1, 2))
	nonPNG := write("notes.txt", []byte("hello there"))
	subdir := filepath.Join(dir, "adir")
	if err := os.MkdirAll(subdir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.png")
	if err := os.Symlink(pngFile, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "scan-alias.json")
	if err := os.Link(scanPath, alias); err != nil { // hard link => os.SameFile
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		output string
		ok     bool
	}{
		{"new file", filepath.Join(dir, "new.png"), true},
		{"existing png", pngFile, true},
		{"non-png", nonPNG, false},
		{"directory", subdir, false},
		{"symlink", link, false},
		{"fifo", fifo, false},
		{"scan path", scanPath, false},
		{"scan alias", alias, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := safeOutputTarget(tc.output, scanPath)
			if (err == nil) != tc.ok {
				t.Fatalf("safeOutputTarget(%q) err = %v, want ok=%v", tc.output, err, tc.ok)
			}
			if err != nil && !strings.HasPrefix(err.Error(), "share:") {
				t.Fatalf("message %q does not start with \"share:\"", err.Error())
			}
		})
	}
}

// Writing the "Wrote share card" line is checked: a failing stdout exits 4
// while the card itself was already written.
func TestShareOutputWriteFailure(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	useSyntheticSharePipeline(t)
	p := filepath.Join(t.TempDir(), "card.png")
	var stderr bytes.Buffer
	if code := run([]string{"share", "-o", p}, failingWriter{}, &stderr); code != 4 {
		t.Fatalf("code %d, want 4, stderr %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "share:") {
		t.Fatalf("stderr %q missing \"share:\"", stderr.String())
	}
	assertCard(t, p)
}

// A stored scan dated in the future is treated as corrupt and re-scanned.
func TestShareFutureScanRescans(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	calls := useSyntheticSharePipeline(t) // now = 2026-11-19T00:00:00Z
	seedStoredScan(t, "2027-06-01T00:00:00Z")
	p := filepath.Join(t.TempDir(), "card.png")
	var out, stderr bytes.Buffer
	if code := run([]string{"share", "-o", p}, &out, &stderr); code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if *calls != 1 {
		t.Fatalf("collect calls = %d, want 1 (future scan must re-scan)", *calls)
	}
	if !strings.Contains(stderr.String(), "future") {
		t.Fatalf("stderr %q missing future notice", stderr.String())
	}
	assertCard(t, p)
}

// A stored scan older than 24h still renders, with a staleness warning and no
// pipeline re-run.
func TestShareStaleScanWarnsButRenders(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	calls := useSyntheticSharePipeline(t)     // now = 2026-11-19T00:00:00Z
	seedStoredScan(t, "2026-11-17T23:00:00Z") // 25h earlier
	p := filepath.Join(t.TempDir(), "card.png")
	var out, stderr bytes.Buffer
	if code := run([]string{"share", "-o", p}, &out, &stderr); code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if *calls != 0 {
		t.Fatalf("collect calls = %d, want 0 (stale scan still renders)", *calls)
	}
	if !strings.Contains(stderr.String(), "--rescan") || !strings.Contains(stderr.String(), "2026-11-17") {
		t.Fatalf("stderr %q missing staleness warning", stderr.String())
	}
	assertCard(t, p)
}

// A stored scan that Load accepts but share.Card.Validate rejects (here the
// score does not match the level band) is treated as corrupt and re-scanned,
// not exit 4.
func TestShareInvalidCardRescans(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	calls := useSyntheticSharePipeline(t)
	sc := scanstore.Scan{RunAt: "2026-11-19T00:00:00Z", HFAIVersion: "dev", Result: score.Result{Score: 10, Level: "HIGH", Confidence: "HIGH"}}
	if err := scanstore.Save(sc); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "card.png")
	var out, stderr bytes.Buffer
	if code := run([]string{"share", "-o", p}, &out, &stderr); code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if *calls != 1 {
		t.Fatalf("collect calls = %d, want 1 (invalid card must re-scan)", *calls)
	}
	if !strings.Contains(stderr.String(), "invalid") {
		t.Fatalf("stderr %q missing invalid notice", stderr.String())
	}
	assertCard(t, p)
}

// An unwritable output location fails the write with exit 4 and a "share:"
// message.
func TestShareUnwritableOutput(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	useSyntheticSharePipeline(t)
	p := filepath.Join(t.TempDir(), "missing-dir", "card.png")
	var out, stderr bytes.Buffer
	if code := run([]string{"share", "-o", p}, &out, &stderr); code != 4 {
		t.Fatalf("code %d, want 4, stderr %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "share:") {
		t.Fatalf("stderr %q missing \"share:\"", stderr.String())
	}
}

func TestNVDScanOutputAndOptOut(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	useSyntheticSharePipeline(t)
	// A usable local NVD base is present, so enrichment reads it with no prompt
	// and no download.
	oldStatus := nvdBaseStatus
	t.Cleanup(func() { nvdBaseStatus = oldStatus })
	nvdBaseStatus = func() (bool, bool) { return true, false }
	original := buildFeeds
	calls := 0
	buildFeeds = func(ctx context.Context, inv inventory.Inventory, cross bool) (correlate.FeedSet, error) {
		fs, err := original(ctx, inv, cross)
		fs.EnrichSeverity = func(_ context.Context, r *correlate.Result) {
			calls++
			for i := range r.Findings {
				if r.Findings[i].CVE == "" {
					continue
				}
				v := 7.5
				r.Findings[i].CVSSBaseScore = &v
				r.Findings[i].CVSSSource = "nvd"
				r.Findings[i].CVSSVersion = "3.1"
			}
			r.Coverage = append(r.Coverage, correlate.CoverageGap{Source: "nvd", Reason: "synthetic notice", Advisory: true})
		}
		return fs, err
	}
	for _, tc := range []struct {
		args   []string
		checks []string
		calls  int
	}{
		{[]string{"scan", "--detailed"}, []string{"NVD CVSS 7.5", "NVD CVSS 3.1 7.5", "synthetic notice"}, 1},
		{[]string{"scan", "--json"}, []string{`"cvss_source":"nvd"`, `"cvss_version":"3.1"`, `"CVSSBaseScore":7.5`, "synthetic notice"}, 2},
		{[]string{"scan", "--no-nvd"}, []string{}, 2},
	} {
		var out, stderr bytes.Buffer
		if code := run(tc.args, &out, &stderr); code != 0 {
			t.Fatalf("%v: %d %s", tc.args, code, stderr.String())
		}
		if calls != tc.calls {
			t.Fatalf("%v: calls %d", tc.args, calls)
		}
		for _, want := range tc.checks {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%v missing %q in %s", tc.args, want, out.String())
			}
		}
		if tc.calls == 2 && len(tc.checks) > 0 {
			saved, err := scanstore.Load()
			if err != nil {
				t.Fatal(err)
			}
			if len(saved.Findings) != 1 || saved.Findings[0].CVSSBaseScore != 7.5 || saved.Findings[0].CVSSVersion != "3.1" || !strings.Contains(strings.Join(saved.Result.Notes, " "), "synthetic notice") {
				t.Fatalf("saved: %+v", saved)
			}
		}
	}
}
