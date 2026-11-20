package main

import (
	"bytes"
	"context"
	"errors"
	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	old, oldFeeds := collect, buildFeeds
	defer func() { collect, buildFeeds = old, oldFeeds }()
	buildFeeds = func(context.Context, inventory.Inventory) (correlate.FeedSet, error) {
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
		{nil, 0, "Risk score:"}, {[]string{"scan", "--recent", "7d"}, 0, "Findings disclosed in the last 7d"}, {[]string{"--recent", "3h"}, 0, "last 3h"}, {[]string{"share"}, 4, "share is not implemented yet"},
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
	if code := run(nil, &out, &stderr); code != 2 || !strings.Contains(stderr.String(), "only Ubuntu 24.04 LTS") {
		t.Fatalf("code %d: %s", code, stderr.String())
	}
}

func TestRecentCommandRouting(t *testing.T) {
	old := collect
	oldFeeds := buildFeeds
	defer func() { collect, buildFeeds = old, oldFeeds }()
	buildFeeds = func(context.Context, inventory.Inventory) (correlate.FeedSet, error) {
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

// An unavailable assessment prints no score and exits 3; a feeds error exits 4.
func TestScanExitCodes(t *testing.T) {
	oldCollect, oldFeeds := collect, buildFeeds
	defer func() { collect, buildFeeds = oldCollect, oldFeeds }()
	collect = func(context.Context, inventory.Dependencies) (inventory.Inventory, error) {
		return inventory.Inventory{}, nil
	}

	buildFeeds = func(context.Context, inventory.Inventory) (correlate.FeedSet, error) {
		return correlate.FeedSet{OSV: correlate.SourceStatus{Reason: "unavailable, no usable cache"}, OVAL: correlate.SourceStatus{Reason: "unavailable, no usable cache"}}, nil
	}
	var out, stderr bytes.Buffer
	if code := run(nil, &out, &stderr); code != 3 || !strings.Contains(out.String(), "Risk score: not available") || strings.Contains(out.String(), "/ 100") {
		t.Fatalf("unavailable: code %d out %q", code, out.String())
	}

	buildFeeds = func(context.Context, inventory.Inventory) (correlate.FeedSet, error) {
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
