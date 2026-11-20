package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/feeds"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/render"
	"github.com/jotadcc/hfai/internal/score"
)

// Build with: go build -ldflags "-X main.version=VERSION -X main.commit=COMMIT -X main.date=DATE" ./cmd/hfai
var version = "dev"
var commit = "unknown"
var date = "unknown"
var collect = inventory.Collect

// buildFeeds fetches (or reads from the offline cache) the feeds for an
// inventory. It is a variable so tests run without a network.
var buildFeeds = func(ctx context.Context, inv inventory.Inventory) (correlate.FeedSet, error) {
	c, err := cache.New(cache.Config{})
	if err != nil {
		return correlate.FeedSet{}, fmt.Errorf("open cache: %w", err)
	}
	return feeds.NewClient(c).BuildFeedSet(ctx, feeds.BuildOptions{Codename: inv.Release.VersionCodename, EnableKEV: true}), nil
}

var now = time.Now

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
func usage(w io.Writer) {
	fmt.Fprintln(w, "Usage: hfai [scan|share] [flags]\n\nCommands:\n  scan       assess this host (default)\n  share      create a share card\n\nFlags:\n  --recent DURATION  filter by a positive number of days or hours (e.g. 7d)\n  --version, -version  print version information\n  --help, -h  show this help")
}

var recentPattern = regexp.MustCompile(`^[0-9]+[dh]$`)

func run(args []string, stdout, stderr io.Writer) int {
	command := "scan"
	seenCommand := false
	var recent time.Duration
	recentLabel := ""
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--help" || arg == "-h":
			usage(stdout)
			return 0
		case arg == "--version" || arg == "-version":
			fmt.Fprintf(stdout, "hfai %s (commit %s, date %s)\n", version, commit, date)
			return 0
		case arg == "scan" || arg == "share":
			if seenCommand || i != 0 {
				usage(stderr)
				return 1
			}
			command = arg
			seenCommand = true
		case arg == "--recent" || strings.HasPrefix(arg, "--recent="):
			if command == "share" {
				usage(stderr)
				return 1
			}
			v := strings.TrimPrefix(arg, "--recent=")
			if arg == "--recent" {
				if i+1 == len(args) {
					usage(stderr)
					return 1
				}
				i++
				v = args[i]
			}
			if !recentPattern.MatchString(v) {
				usage(stderr)
				return 1
			}
			n, err := strconv.ParseUint(v[:len(v)-1], 10, 32)
			if err != nil || n == 0 {
				usage(stderr)
				return 1
			}
			unit := time.Hour
			if v[len(v)-1] == 'd' {
				unit = 24 * time.Hour
			}
			if n > uint64((1<<63-1)/unit) {
				usage(stderr)
				return 1
			}
			recent, recentLabel = time.Duration(n)*unit, v
		default:
			usage(stderr)
			return 1
		}
	}
	if command == "share" {
		fmt.Fprintln(stderr, "share is not implemented yet")
		return 4
	}
	return scan(stdout, stderr, recent, recentLabel)
}

// scan runs the full pipeline: inventory, feeds, correlation, scoring and the
// terminal summary. Exit codes follow docs/architecture.md: 0 scored, 2
// inventory detection failed, 3 assessment unavailable, 4 internal error.
func scan(stdout, stderr io.Writer, recent time.Duration, recentLabel string) int {
	ctx := context.Background()
	inv, err := collect(ctx, inventory.Dependencies{})
	if err != nil {
		fmt.Fprintf(stderr, "system/inventory detection failed: %v\n", err)
		return 2
	}
	fs, err := buildFeeds(ctx, inv)
	if err != nil {
		fmt.Fprintf(stderr, "feeds: %v\n", err)
		return 4
	}
	res := correlate.Correlate(inv, fs)
	result := score.Score(res)
	opts := render.Options{Color: useColor(), Width: terminalWidth(), Recent: recent, RecentLabel: recentLabel, Now: now()}
	if err := render.Summary(stdout, result, res.Findings, opts); err != nil {
		fmt.Fprintf(stderr, "write summary: %v\n", err)
		return 4
	}
	if result.Unavailable {
		return 3
	}
	return 0
}

// useColor follows NO_COLOR (any non-empty value disables color) and only
// colors a terminal.
func useColor() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func terminalWidth() int {
	if n, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && n >= 40 {
		return n
	}
	return 80
}
