package main

import (
	"context"
	"errors"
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
	"github.com/jotadcc/hfai/internal/scanstore"
	"github.com/jotadcc/hfai/internal/score"
	"github.com/jotadcc/hfai/internal/share"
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
	fmt.Fprintln(w, "Usage: hfai [scan|share] [flags]\n\nCommands:\n  scan       assess this host (default)\n  share      create a share card\n\nFlags:\n  --recent DURATION    (scan) filter by a positive number of days or hours (e.g. 7d)\n  --rescan             (share) ignore the saved scan and assess again\n  -o, --output PATH    (share) write the card to PATH (default ./hfai-card.png)\n  --version, -version  print version information\n  --help, -h           show this help")
}

var recentPattern = regexp.MustCompile(`^[0-9]+[dh]$`)

func run(args []string, stdout, stderr io.Writer) int {
	command := "scan"
	seenCommand := false
	var recent time.Duration
	recentLabel := ""
	rescan := false
	output := ""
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
			if command != "scan" {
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
		case arg == "--rescan":
			if command != "share" {
				usage(stderr)
				return 1
			}
			rescan = true
		case arg == "-o" || arg == "--output" || strings.HasPrefix(arg, "--output="):
			if command != "share" {
				usage(stderr)
				return 1
			}
			v := strings.TrimPrefix(arg, "--output=")
			if arg == "-o" || arg == "--output" {
				if i+1 == len(args) {
					usage(stderr)
					return 1
				}
				i++
				v = args[i]
			}
			if v == "" {
				usage(stderr)
				return 1
			}
			output = v
		default:
			usage(stderr)
			return 1
		}
	}
	if command == "share" {
		return shareCard(stdout, stderr, rescan, output)
	}
	return scan(stdout, stderr, recent, recentLabel)
}

// runScan runs the assessment pipeline (inventory, feeds, correlation,
// scoring), persists the resulting Scan, and returns the score result, the
// correlation result (for the terminal summary) and the saved Scan. On failure
// it writes a message to stderr and returns a non-negative exit code; on
// success the returned code is -1. A save failure is only a warning and never
// changes the exit code — the scan itself succeeded.
func runScan(stderr io.Writer) (score.Result, correlate.Result, scanstore.Scan, int) {
	ctx := context.Background()
	inv, err := collect(ctx, inventory.Dependencies{})
	if err != nil {
		fmt.Fprintf(stderr, "system/inventory detection failed: %v\n", err)
		return score.Result{}, correlate.Result{}, scanstore.Scan{}, 2
	}
	fs, err := buildFeeds(ctx, inv)
	if err != nil {
		fmt.Fprintf(stderr, "feeds: %v\n", err)
		return score.Result{}, correlate.Result{}, scanstore.Scan{}, 4
	}
	res := correlate.Correlate(inv, fs)
	result := score.Score(res)
	sc := scanstore.Scan{
		RunAt:       now().UTC().Format(time.RFC3339),
		HFAIVersion: version,
		Result:      result,
	}
	if err := scanstore.Save(sc); err != nil {
		fmt.Fprintf(stderr, "warning: could not save scan: %v\n", err)
	}
	return result, res, sc, -1
}

// scan runs the pipeline and renders the terminal summary. Exit codes follow
// docs/architecture.md: 0 scored, 2 inventory detection failed, 3 assessment
// unavailable, 4 internal error.
func scan(stdout, stderr io.Writer, recent time.Duration, recentLabel string) int {
	result, res, _, code := runScan(stderr)
	if code >= 0 {
		return code
	}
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

// share renders a PNG card from the most recent persisted scan. It re-scans
// only when no scan exists, when the stored scan is corrupt, or when --rescan
// is given; otherwise it reads the card entirely from disk with no pipeline
// call. An unavailable result still writes a card, then exits 3 like scan;
// card-building and write errors exit 4.
func shareCard(stdout, stderr io.Writer, rescan bool, output string) int {
	if output == "" {
		output = "hfai-card.png"
	}
	sc, err := scanstore.Load()
	needScan := rescan
	switch {
	case errors.Is(err, scanstore.ErrNoScan):
		needScan = true
	case errors.Is(err, scanstore.ErrCorrupt):
		fmt.Fprintf(stderr, "stored scan is unreadable (%v); running a fresh scan\n", err)
		needScan = true
	case err != nil:
		fmt.Fprintf(stderr, "share: %v\n", err)
		return 4
	}
	if needScan {
		// Use the in-memory Scan: a save warning must not stop the card, and
		// reloading would miss a result that failed to persist.
		_, _, freshScan, code := runScan(stderr)
		if code >= 0 {
			return code
		}
		sc = freshScan
	}

	result := sc.Result
	createdAt, err := time.Parse(time.RFC3339, sc.RunAt)
	if err != nil {
		fmt.Fprintf(stderr, "share: invalid scan timestamp %q: %v\n", sc.RunAt, err)
		return 4
	}
	verdict, err := share.VerdictFor(result.Level, result.Unavailable)
	if err != nil {
		fmt.Fprintf(stderr, "share: %v\n", err)
		return 4
	}
	card := share.Card{
		Score:       result.Score,
		Level:       result.Level,
		Verdict:     verdict,
		Confidence:  result.Confidence,
		Unavailable: result.Unavailable,
		Counts:      share.SeverityCounts{Critical: result.Counts.Critical, High: result.Counts.High, Medium: result.Counts.Medium},
		HFAIVersion: sc.HFAIVersion,
		CreatedAt:   createdAt,
	}
	if err := share.WriteFile(output, card); err != nil {
		fmt.Fprintf(stderr, "share: %v\n", err)
		return 4
	}
	fmt.Fprintf(stdout, "Wrote share card to %s\n", output)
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
