package main

import (
	"bytes"
	"context"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	old := collect
	defer func() { collect = old }()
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
		{nil, 4, "scan is not implemented yet"}, {[]string{"scan", "--recent", "7d"}, 4, "scan is not implemented yet"}, {[]string{"--recent", "3h"}, 4, "scan is not implemented yet"}, {[]string{"share"}, 4, "share is not implemented yet"},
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
	defer func() { collect = old }()
	for _, tt := range []struct {
		name        string
		args        []string
		code, calls int
	}{
		{"explicit scan", []string{"scan", "--recent", "7d"}, 4, 1},
		{"default scan", []string{"--recent", "7d"}, 4, 1},
		{"equals", []string{"--recent=7d"}, 4, 1},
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
