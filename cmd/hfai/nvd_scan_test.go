package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/feeds"
	"github.com/jotadcc/hfai/internal/inventory"
)

var errSyntheticUpdate = errors.New("synthetic update failure")

// failReader fails on any read, proving a path did not consult stdin.
type failReader struct{ t *testing.T }

func (f failReader) Read([]byte) (int, error) {
	f.t.Fatal("stdin was read when it should not have been")
	return 0, io.EOF
}

// scanNVDHarness wires a synthetic scan pipeline whose NVD enrichment is a stub
// counting its calls, and lets a test control the local-base status, the update
// seam, the terminal checks and stdin. Everything is synthetic.
type scanNVDHarness struct {
	enrichCalls int
	updateCalls int
}

func newScanNVDHarness(t *testing.T) *scanNVDHarness {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	h := &scanNVDHarness{}
	oldCollect, oldFeeds, oldNow := collect, buildFeeds, now
	oldStatus, oldUpdate := nvdBaseStatus, updateNVD
	oldSin, oldSerr, oldReader := stdinIsTerminal, stderrIsTerminal, stdinReader
	t.Cleanup(func() {
		collect, buildFeeds, now = oldCollect, oldFeeds, oldNow
		nvdBaseStatus, updateNVD = oldStatus, oldUpdate
		stdinIsTerminal, stderrIsTerminal, stdinReader = oldSin, oldSerr, oldReader
	})
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		return inventory.Inventory{Packages: []dpkg.ResolvedPackage{{BinaryPackage: "sample", BinaryVersion: "1.0", SourcePackage: "sample", SourceVersion: "1.0"}}}, nil
	}
	buildFeeds = func(context.Context, inventory.Inventory, bool) (correlate.FeedSet, error) {
		return correlate.FeedSet{
			OSV:        correlate.SourceStatus{Available: true},
			OVAL:       correlate.SourceStatus{Available: true},
			Advisories: map[string][]correlate.Advisory{"sample": {{CVE: "CVE-2025-1234", SourcePackage: "sample", Status: "needed", Source: "osv"}}},
			EnrichSeverity: func(_ context.Context, r *correlate.Result) {
				h.enrichCalls++
				for i := range r.Findings {
					if r.Findings[i].CVE == "" {
						continue
					}
					v := 7.5
					r.Findings[i].CVSSBaseScore = &v
					r.Findings[i].CVSSSource = "nvd"
					r.Findings[i].CVSSVersion = "3.1"
				}
			},
		}, nil
	}
	now = func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }
	updateNVD = func(_ context.Context, out io.Writer) error {
		h.updateCalls++
		_, _ = io.WriteString(out, "NVD update complete\n")
		return nil
	}
	// Default: no local base, not a terminal.
	nvdBaseStatus = func() (bool, bool) { return false, true }
	stdinIsTerminal = func() bool { return false }
	stderrIsTerminal = func() bool { return false }
	return h
}

func (h *scanNVDHarness) setTTY(in string) {
	stdinIsTerminal = func() bool { return true }
	stderrIsTerminal = func() bool { return true }
	stdinReader = strings.NewReader(in)
}

func TestScanNoBaseInteractiveYesRunsUpdate(t *testing.T) {
	t.Setenv("TERM", "xterm")
	h := newScanNVDHarness(t)
	h.setTTY("y\n")
	var out, stderr bytes.Buffer
	if code := run([]string{"scan"}, &out, &stderr); code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if h.updateCalls != 1 || h.enrichCalls != 1 {
		t.Fatalf("update=%d enrich=%d", h.updateCalls, h.enrichCalls)
	}
	if !strings.Contains(stderr.String(), "Run it now? [y/N]") {
		t.Fatalf("missing prompt: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "\r"+nvdNoBaseExplain) {
		t.Fatalf("indicator not cleared before prompt: %q", stderr.String())
	}
	if !strings.Contains(out.String(), "NVD CVSS") {
		t.Fatalf("finding not enriched: %q", out.String())
	}
}

func TestScanNoBaseInteractiveNoSkipsNVD(t *testing.T) {
	for _, in := range []string{"n\n", "\n"} {
		h := newScanNVDHarness(t)
		h.setTTY(in)
		var out, stderr bytes.Buffer
		if code := run([]string{"scan", "--detailed"}, &out, &stderr); code != 0 {
			t.Fatalf("code %d", code)
		}
		if h.updateCalls != 0 || h.enrichCalls != 0 {
			t.Fatalf("update=%d enrich=%d for input %q", h.updateCalls, h.enrichCalls, in)
		}
		if !strings.Contains(stderr.String(), "Run it now? [y/N]") {
			t.Fatalf("missing prompt: %q", stderr.String())
		}
		if !strings.Contains(out.String(), "no local database") {
			t.Fatalf("missing coverage notice in summary: %q", out.String())
		}
	}
}

func TestScanNoBaseNonInteractiveNoPrompt(t *testing.T) {
	h := newScanNVDHarness(t)
	var out, stderr bytes.Buffer
	if code := run([]string{"scan", "--detailed"}, &out, &stderr); code != 0 {
		t.Fatalf("code %d", code)
	}
	if h.updateCalls != 0 || h.enrichCalls != 0 {
		t.Fatalf("update=%d enrich=%d", h.updateCalls, h.enrichCalls)
	}
	if strings.Contains(stderr.String(), "Run it now?") {
		t.Fatalf("prompted without a TTY: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "No local NVD (National Vulnerability Database, run by NIST) database") {
		t.Fatalf("missing stderr notice: %q", stderr.String())
	}
	if !strings.Contains(out.String(), "no local database") {
		t.Fatalf("missing coverage notice in summary: %q", out.String())
	}
}

func TestScanJSONNoBaseNoPromptNoticeInCoverage(t *testing.T) {
	h := newScanNVDHarness(t)
	h.setTTY("y\n") // even with a "TTY", --json must not prompt
	var out, stderr bytes.Buffer
	if code := run([]string{"scan", "--json"}, &out, &stderr); code != 0 {
		t.Fatalf("code %d", code)
	}
	if h.updateCalls != 0 || h.enrichCalls != 0 {
		t.Fatalf("update=%d enrich=%d", h.updateCalls, h.enrichCalls)
	}
	if strings.Contains(stderr.String(), "Run it now?") {
		t.Fatalf("prompted in --json mode: %q", stderr.String())
	}
	if !strings.Contains(out.String(), "no local database") {
		t.Fatalf("missing notice in JSON: %q", out.String())
	}
}

func TestScanNoNVDSkipsEverything(t *testing.T) {
	h := newScanNVDHarness(t)
	h.setTTY("y\n")
	var out, stderr bytes.Buffer
	if code := run([]string{"scan", "--no-nvd"}, &out, &stderr); code != 0 {
		t.Fatalf("code %d", code)
	}
	if h.updateCalls != 0 || h.enrichCalls != 0 {
		t.Fatalf("update=%d enrich=%d", h.updateCalls, h.enrichCalls)
	}
	if strings.Contains(stderr.String(), "Run it now?") || strings.Contains(out.String(), "no local database") {
		t.Fatalf("--no-nvd should not prompt or add the missing-base notice: %q / %q", stderr.String(), out.String())
	}
}

func TestScanUpdateFlagRunsUpdateWithoutStdin(t *testing.T) {
	h := newScanNVDHarness(t)
	stdinReader = failReader{t}
	var out, stderr bytes.Buffer
	if code := run([]string{"scan", "--update"}, &out, &stderr); code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if h.updateCalls != 1 || h.enrichCalls != 1 {
		t.Fatalf("update=%d enrich=%d", h.updateCalls, h.enrichCalls)
	}
	if !strings.Contains(out.String(), "NVD CVSS") {
		t.Fatalf("finding not enriched after --update: %q", out.String())
	}
}

func TestScanUpdateProgressModes(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		live bool
	}{
		{"default", []string{"scan", "--update"}, true},
		{"quiet", []string{"scan", "--update", "--quiet"}, false},
		{"json", []string{"scan", "--update", "--json"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newScanNVDHarness(t)
			t.Setenv("TERM", "xterm")
			h.setTTY("")
			updateNVD = func(ctx context.Context, out io.Writer) error {
				h.updateCalls++
				if p := updateProgress(ctx); p != nil {
					p.Start("NVD feed", "bytes", 10)
					p.Update(10, 10)
					p.Finish()
				}
				_, _ = io.WriteString(out, "NVD update complete\n")
				return nil
			}
			var out, stderr bytes.Buffer
			if code := run(tc.args, &out, &stderr); code != 0 || h.updateCalls != 1 {
				t.Fatalf("code=%d updates=%d stderr=%q", code, h.updateCalls, stderr.String())
			}
			if got := strings.Contains(stderr.String(), "NVD feed"); got != tc.live {
				t.Fatalf("live progress=%v stderr=%q", got, stderr.String())
			}
			if !strings.Contains(stderr.String(), "NVD update complete\n") || strings.Contains(stderr.String(), "\x1b") || (!tc.live && strings.Contains(stderr.String(), "\r")) {
				t.Fatalf("stderr=%q", stderr.String())
			}
			if strings.Contains(out.String(), "NVD feed") || strings.Contains(out.String(), "NVD update complete") {
				t.Fatalf("update output on stdout: %q", out.String())
			}
		})
	}
}

func TestScanStaleBaseEnrichesWithNotice(t *testing.T) {
	h := newScanNVDHarness(t)
	nvdBaseStatus = func() (bool, bool) { return true, true } // present but stale
	var out, stderr bytes.Buffer
	if code := run([]string{"scan", "--detailed"}, &out, &stderr); code != 0 {
		t.Fatalf("code %d", code)
	}
	if h.updateCalls != 0 || h.enrichCalls != 1 {
		t.Fatalf("update=%d enrich=%d", h.updateCalls, h.enrichCalls)
	}
	if !strings.Contains(stderr.String(), "stale") {
		t.Fatalf("missing staleness notice on stderr: %q", stderr.String())
	}
	if !strings.Contains(out.String(), "stale") {
		t.Fatalf("missing staleness notice in summary: %q", out.String())
	}
}

func TestUpdateCommand(t *testing.T) {
	oldUpdate := updateNVD
	t.Cleanup(func() { updateNVD = oldUpdate })

	// Success: progress goes to stdout, exit 0.
	updateNVD = func(_ context.Context, out io.Writer) error {
		_, _ = io.WriteString(out, "NVD update complete\n")
		return nil
	}
	var out, stderr bytes.Buffer
	if code := run([]string{"update"}, &out, &stderr); code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if !strings.Contains(out.String(), "NVD update complete") {
		t.Fatalf("missing summary on stdout: %q", out.String())
	}

	// Failure with no usable base: exit non-zero, message on stderr.
	updateNVD = func(context.Context, io.Writer) error { return errSyntheticUpdate }
	out.Reset()
	stderr.Reset()
	if code := run([]string{"update"}, &out, &stderr); code == 0 {
		t.Fatalf("expected non-zero exit on update failure")
	}
	if !strings.Contains(stderr.String(), "update:") {
		t.Fatalf("missing update error on stderr: %q", stderr.String())
	}
}

func TestScanUpdateShareFlagsAreUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"share", "--update"},
		{"share", "--no-nvd"},
		{"update", "--json"},
		{"clean", "--json"},
		{"scan", "--all"},
		{"scan", "--yes"},
		{"scan", "--no-nvd", "--update"},
	} {
		var out, stderr bytes.Buffer
		if code := run(args, &out, &stderr); code != 1 {
			t.Fatalf("%v: code %d, want 1", args, code)
		}
		if !strings.Contains(stderr.String(), "Usage:") {
			t.Fatalf("%v: missing usage: %q", args, stderr.String())
		}
	}
}

func TestScanProgress(t *testing.T) {
	t.Setenv("TERM", "xterm")
	for _, tc := range []struct {
		name string
		tty  bool
		args []string
		want bool
	}{
		{"non terminal", false, []string{"scan"}, false},
		{"terminal", true, []string{"scan"}, true},
		{"json", true, []string{"scan", "--json"}, false},
		{"quiet", true, []string{"scan", "--quiet"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newScanNVDHarness(t)
			nvdBaseStatus = func() (bool, bool) { return true, false }
			stderrIsTerminal = func() bool { return tc.tty }
			var out, stderr bytes.Buffer
			if code := run(tc.args, &out, &stderr); code != 0 {
				t.Fatalf("code %d: %s", code, stderr.String())
			}
			if got := strings.Contains(stderr.String(), "Matching packages against advisories"); got != tc.want {
				t.Fatalf("progress=%v: %q", got, stderr.String())
			}
			if strings.Contains(out.String(), "Matching packages against advisories") {
				t.Fatal("progress on stdout")
			}
		})
	}
}

func TestScanDisplayFlags(t *testing.T) {
	newScanNVDHarness(t)
	for _, prefix := range [][]string{nil, {"scan"}} {
		for _, flag := range []string{"--detailed", "--no-color"} {
			var out, errout bytes.Buffer
			args := append(append([]string{}, prefix...), flag, "--no-nvd")
			if code := run(args, &out, &errout); code != 0 {
				t.Fatalf("%v: %d %s", args, code, &errout)
			}
			if strings.ContainsAny(out.String(), "\x1b◆⚒☷⚠●") {
				t.Fatalf("plain output: %s", &out)
			}
		}
	}
	for _, command := range []string{"share", "update", "clean"} {
		for _, flag := range []string{"--detailed", "--no-color"} {
			var out, errout bytes.Buffer
			if code := run([]string{command, flag}, &out, &errout); code != 1 || !strings.Contains(errout.String(), "Usage:") {
				t.Fatalf("%s %s: %d %s", command, flag, code, &errout)
			}
		}
	}
	var plain, detailed, errout bytes.Buffer
	if run([]string{"--json", "--no-nvd"}, &plain, &errout) != 0 || run([]string{"--json", "--detailed", "--no-nvd"}, &detailed, &errout) != 0 || plain.String() != detailed.String() {
		t.Fatal("detailed changed JSON")
	}
	t.Setenv("NO_COLOR", "1")
	if useColorWriter(nil) || useColorWriter(&plain) {
		t.Fatal("NO_COLOR or non-terminal ignored")
	}
}

func TestDefaultNVDDataQualityWarning(t *testing.T) {
	newScanNVDHarness(t)
	var out, errout bytes.Buffer
	if code := run([]string{"scan"}, &out, &errout); code != 0 {
		t.Fatalf("code %d: %s", code, &errout)
	}
	if !strings.Contains(out.String(), "Warning: Some data is incomplete or out of date") || !strings.Contains(errout.String(), "No local NVD") {
		t.Fatalf("output: %s; stderr: %s", &out, &errout)
	}
}

func TestScanUpdateContinuesWhenUpdateLocked(t *testing.T) {
	newScanNVDHarness(t)
	root := t.TempDir()
	lock, err := feeds.AcquireNVDUpdateLock(root)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	updateNVD = func(context.Context, io.Writer) error {
		_, err := feeds.AcquireNVDUpdateLock(root)
		return err
	}
	var out, stderr bytes.Buffer
	if code := run([]string{"scan", "--update"}, &out, &stderr); code != 0 {
		t.Fatalf("code %d: %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "Another hfai update is already running") || !strings.Contains(stderr.String(), "Continuing without NVD") || strings.Contains(stderr.String(), "hfai update failed") {
		t.Fatalf("notice: %s", stderr.String())
	}
}

func TestUpdateProgressStreams(t *testing.T) {
	oldUpdate, oldTerminal := updateNVD, stderrIsTerminal
	t.Cleanup(func() { updateNVD, stderrIsTerminal = oldUpdate, oldTerminal })
	t.Setenv("TERM", "xterm")
	updateNVD = func(ctx context.Context, out io.Writer) error {
		if p := updateProgress(ctx); p != nil {
			p.Start("feed", "bytes", 10)
			p.Update(10, 10)
			p.Finish()
		}
		fmt.Fprintln(out, "summary")
		return nil
	}
	for _, tty := range []bool{false, true} {
		stderrIsTerminal = func() bool { return tty }
		var out, errOut bytes.Buffer
		if code := updateCommand(&out, &errOut, false); code != 0 || out.String() != "summary\n" {
			t.Fatalf("code=%d stdout=%q", code, out.String())
		}
		if tty != strings.Contains(errOut.String(), "\r") || strings.Contains(errOut.String(), "\x1b") {
			t.Fatalf("tty=%v stderr=%q", tty, errOut.String())
		}
	}
	t.Setenv("TERM", "dumb")
	stderrIsTerminal = func() bool { return true }
	var dumbOut, dumbErr bytes.Buffer
	if updateCommand(&dumbOut, &dumbErr, false) != 0 || strings.ContainsAny(dumbErr.String(), "\r\x1b") || dumbOut.String() != "summary\n" {
		t.Fatalf("stdout=%q stderr=%q", dumbOut.String(), dumbErr.String())
	}
	updateNVD = func(context.Context, io.Writer) error { return nil }
	var out, errOut bytes.Buffer
	if updateCommand(&out, &errOut, false) != 0 || out.String() != "NVD update complete.\n" {
		t.Fatalf("stdout=%q", out.String())
	}
}

func TestScanProgressPreservesStdout(t *testing.T) {
	t.Setenv("TERM", "xterm")
	newScanNVDHarness(t)
	nvdBaseStatus = func() (bool, bool) { return true, false }
	for _, args := range [][]string{{"scan"}, {"scan", "--json"}} {
		var plain, live, stderr bytes.Buffer
		stderrIsTerminal = func() bool { return false }
		if code := run(args, &plain, &stderr); code != 0 {
			t.Fatalf("%v: code %d", args, code)
		}
		stderr.Reset()
		stderrIsTerminal = func() bool { return true }
		if code := run(args, &live, &stderr); code != 0 {
			t.Fatalf("%v: code %d", args, code)
		}
		if plain.String() != live.String() {
			t.Fatalf("%v: stdout changed with terminal progress", args)
		}
	}
}
