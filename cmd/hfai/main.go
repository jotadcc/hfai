package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/distro"
	"github.com/jotadcc/hfai/internal/feeds"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/progress"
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

// cacheConfig configures the cache.Cache the real buildFeeds below opens.
// It is a variable (rather than inlined) so a test can point the HTTP
// transport, retry/backoff and root at a synthetic failing or local server
// while still exercising the real buildFeeds body end to end.
var cacheConfig = cache.Config{}

// buildFeeds fetches (or reads from the offline cache) the feeds for an
// inventory. It is a variable so tests run without a network. trackerCrossCheck
// opts into the Ubuntu CVE Tracker cross-check (off by default); see run().
var buildFeeds = func(ctx context.Context, inv inventory.Inventory, trackerCrossCheck bool) (correlate.FeedSet, error) {
	c, err := cache.New(cacheConfig)
	if err != nil {
		return correlate.FeedSet{}, fmt.Errorf("open cache: %w", err)
	}
	// rel is looked up again rather than threaded through Inventory (a frozen
	// shared type, docs/architecture.md): inv.Release already passed
	// system.CheckSupported inside inventory.Collect, so this always finds a
	// non-rejected row. Inventory is always supplied so BuildFeedSet scopes the
	// retained OSV advisories to this host (the primary scan-memory lever); it
	// additionally scopes the tracker cross-check when that is enabled.
	rel, _ := distro.Lookup(inv.Release.ID, inv.Release.VersionID, inv.Release.VersionCodename)
	opts := feeds.BuildOptions{Codename: inv.Release.VersionCodename, Release: rel, EnableKEV: true, Inventory: inv}
	switch {
	case rel.Family == "debian":
		// The Debian provider streams the tracker JSON and OSV archive keyed on
		// the installed source packages (design §4), so they are always passed —
		// the Canonical-only tracker cross-check does not apply to Debian.
		opts.Packages = distinctSourcePackages(inv)
	case trackerCrossCheck:
		opts.EnableTrackerCrossCheck = true
		opts.Packages = distinctSourcePackages(inv)
	}
	client := feeds.NewClient(c)
	fs := client.BuildFeedSet(ctx, opts)
	fs.EnrichSeverity = client.EnrichNVD
	return fs, nil
}

// distinctSourcePackages lists each installed source package once, in
// first-seen order, so the CVE Tracker cross-check is run per source package.
func distinctSourcePackages(inv inventory.Inventory) []string {
	seen := make(map[string]bool)
	var out []string
	for _, p := range inv.Packages {
		if p.SourcePackage == "" || seen[p.SourcePackage] {
			continue
		}
		seen[p.SourcePackage] = true
		out = append(out, p.SourcePackage)
	}
	return out
}

var now = time.Now

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
func usage(w io.Writer) {
	fmt.Fprintln(w, "Scan activity and update progress are shown on terminals and adapt to their width. Update status goes to stderr; the final summary goes to stdout.")
	fmt.Fprintln(w, "Usage: hfai [scan|share|update|clean] [flags]\n\nCommands:\n  scan       assess this host (default)\n  share      create a share card\n  update     download or refresh the local NVD (National Vulnerability Database, run by NIST)\n  clean      delete the local NVD database (or the whole cache with --all)\n\nFlags:\n  --no-nvd               (scan) skip NVD severity enrichment\n  --update               (scan) if no local NVD database is present, run update\n                         without asking, then scan\n  --json                 (scan) output JSON\n  --detailed             (scan) show the full explanation\n  --no-color             (scan) disable color and icons\n  --quiet                (scan) suppress live scan and update progress\n  --recent DURATION      (scan) filter by a positive number of days or hours (e.g. 7d)\n  --tracker-cross-check  (scan) opt into the Ubuntu CVE Tracker cross-check (off by\n                         default; Canonical states that API is a work in progress,\n                         not intended for production/automated use — HFAI uses it\n                         only as a fail-soft cross-check)\n  --rescan               (share) ignore the saved scan and assess again\n  -o, --output PATH      (share) write the card to PATH (default ./hfai-card.png)\n  --full                 (update) rebuild all yearly feeds\n  --yes                  (clean) do not ask for confirmation\n  --all                  (clean) delete the entire HFAI feed cache, not only NVD\n  --version, -version    print version information\n  --help, -h             show this help")
}

var recentPattern = regexp.MustCompile(`^[0-9]+[dh]$`)

func run(args []string, stdout, stderr io.Writer) int {
	command := "scan"
	seenCommand := false
	var recent time.Duration
	recentLabel := ""
	rescan := false
	trackerCrossCheck := false
	noNVD, jsonOutput, updateOnMissing, quiet := false, false, false, false
	cleanYes, cleanAll := false, false
	full := false
	detailed, noColor := false, false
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
		case arg == "scan" || arg == "share" || arg == "update" || arg == "clean":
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
		case arg == "--no-nvd":
			if command != "scan" {
				usage(stderr)
				return 1
			}
			noNVD = true
		case arg == "--update":
			if command != "scan" {
				usage(stderr)
				return 1
			}
			updateOnMissing = true
		case arg == "--full":
			if command != "update" {
				usage(stderr)
				return 1
			}
			full = true
		case arg == "--yes":
			if command != "clean" {
				usage(stderr)
				return 1
			}
			cleanYes = true
		case arg == "--all":
			if command != "clean" {
				usage(stderr)
				return 1
			}
			cleanAll = true
		case arg == "--quiet":
			if command != "scan" {
				usage(stderr)
				return 1
			}
			quiet = true
		case arg == "--detailed" || arg == "--no-color":
			if command != "scan" {
				usage(stderr)
				return 1
			}
			if arg == "--detailed" {
				detailed = true
			} else {
				noColor = true
			}
		case arg == "--json":
			if command != "scan" {
				usage(stderr)
				return 1
			}
			jsonOutput = true
		case arg == "--tracker-cross-check":
			if command != "scan" {
				usage(stderr)
				return 1
			}
			trackerCrossCheck = true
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
				// The separate form must not swallow the next flag as a path.
				// The --output=... form still allows any non-empty value.
				if strings.HasPrefix(v, "-") {
					usage(stderr)
					return 1
				}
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
	if noNVD && updateOnMissing {
		usage(stderr)
		return 1
	}
	switch command {
	case "share":
		return shareCard(stdout, stderr, rescan, output)
	case "update":
		return updateCommand(stdout, stderr, full)
	case "clean":
		return cleanCommand(stdout, stderr, cleanAll, cleanYes)
	}
	return scanWithRenderOptions(stdout, stderr, recent, recentLabel, trackerCrossCheck, noNVD, jsonOutput, updateOnMissing, detailed, noColor, quiet)
}

// runScan runs the assessment pipeline (inventory, feeds, correlation,
// scoring), persists the resulting Scan, and returns the score result, the
// correlation result (for the terminal summary) and the saved Scan. On failure
// it writes a message to stderr and returns a non-negative exit code; on
// success the returned code is -1. A save failure is only a warning and never
// changes the exit code — the scan itself succeeded.
func runScan(stdout, stderr io.Writer, trackerCrossCheck bool) (score.Result, correlate.Result, scanstore.Scan, int) {
	return runScanOptions(stdout, stderr, scanNVDOptions{trackerCrossCheck: trackerCrossCheck})
}

// scanNVDOptions carries the NVD-related scan flags that drive enrichment and
// the missing-database prompt.
type scanNVDOptions struct {
	trackerCrossCheck bool
	noNVD             bool
	jsonOutput        bool
	quiet             bool
	update            bool // --update: run update without asking when no base exists
}

func runScanOptions(stdout, stderr io.Writer, opts scanNVDOptions) (score.Result, correlate.Result, scanstore.Scan, int) {
	ctx := context.Background()
	indicator := progress.NewSpinner(stderr, !opts.quiet && !opts.jsonOutput && progress.Live(stderrIsTerminal))
	defer indicator.Stop()
	indicator.Start("Reading installed packages")
	inv, err := collect(ctx, inventory.Dependencies{})
	if err != nil {
		indicator.Stop()
		fmt.Fprintf(stderr, "system/inventory detection failed: %v\n", err)
		return score.Result{}, correlate.Result{}, scanstore.Scan{}, 2
	}
	indicator.Start("Loading vulnerability feeds")
	fs, err := buildFeeds(ctx, inv, opts.trackerCrossCheck)
	if err != nil {
		indicator.Stop()
		fmt.Fprintf(stderr, "feeds: %v\n", err)
		return score.Result{}, correlate.Result{}, scanstore.Scan{}, 4
	}
	indicator.Start("Matching packages against advisories")
	res := correlate.Correlate(inv, fs)
	res.DistroID = inv.Release.ID
	// Release the feed set before NVD enrichment and collect it, so streaming
	// the NVD index does not stack on top of the OSV/OVAL heap: peak RSS stays
	// at the correlation peak instead of growing by the GC headroom.
	enrich := fs.EnrichSeverity
	fs = correlate.FeedSet{}
	if enrich != nil {
		indicator.Stop()
		wrappedEnrich := func(ctx context.Context, res *correlate.Result) {
			indicator.Start("Loading NVD severity data")
			defer indicator.Stop()
			enrich(ctx, res)
		}
		applyNVD(ctx, stdout, stderr, &res, wrappedEnrich, opts)
	}
	indicator.Start("Scoring")
	result := score.Score(res)
	indicator.Stop()
	sc := scanstore.Scan{
		RunAt:       now().UTC().Format(time.RFC3339),
		HFAIVersion: version,
		Result:      result,
	}
	for _, f := range res.Findings {
		if f.CVSSSource == "nvd" && f.CVSSBaseScore != nil {
			sc.Findings = append(sc.Findings, scanstore.NVDProvenance{CVE: f.CVE, SourcePackage: f.SourcePackage, InstalledVersion: f.InstalledVersion, CVSSBaseScore: *f.CVSSBaseScore, CVSSSource: f.CVSSSource, CVSSVersion: f.CVSSVersion, CVSSMetricType: f.CVSSMetricType})
		}
	}
	if err := scanstore.Save(sc); err != nil {
		fmt.Fprintf(stderr, "warning: could not save scan: %v\n", err)
	}
	return result, res, sc, -1
}

// scan runs the pipeline and renders the terminal summary. Exit codes follow
// docs/architecture.md: 0 scored, 2 inventory detection failed, 3 assessment
// unavailable, 4 internal error.
func scan(stdout, stderr io.Writer, recent time.Duration, recentLabel string, trackerCrossCheck bool) int {
	return scanWithOptions(stdout, stderr, recent, recentLabel, trackerCrossCheck, false, false, false)
}

func scanWithOptions(stdout, stderr io.Writer, recent time.Duration, recentLabel string, trackerCrossCheck, noNVD, jsonOutput, update bool, quiet ...bool) int {
	isQuiet := len(quiet) > 0 && quiet[0]
	return scanWithRenderOptions(stdout, stderr, recent, recentLabel, trackerCrossCheck, noNVD, jsonOutput, update, false, false, isQuiet)
}

func scanWithRenderOptions(stdout, stderr io.Writer, recent time.Duration, recentLabel string, trackerCrossCheck, noNVD, jsonOutput, update, detailed, noColor, quiet bool) int {
	result, res, _, code := runScanOptions(stdout, stderr, scanNVDOptions{trackerCrossCheck: trackerCrossCheck, noNVD: noNVD, jsonOutput: jsonOutput, update: update, quiet: quiet})
	if code >= 0 {
		return code
	}
	if jsonOutput {
		if err := json.NewEncoder(stdout).Encode(struct {
			Result   score.Result        `json:"result"`
			Findings []correlate.Finding `json:"findings"`
		}{result, res.Findings}); err != nil {
			fmt.Fprintf(stderr, "write JSON: %v\n", err)
			return 4
		}
		if result.Unavailable {
			return 3
		}
		return 0
	}
	opts := render.Options{Color: !noColor && useColorWriter(stdout), Detailed: detailed, Distro: res.DistroID, Width: terminalWidth(), Recent: recent, RecentLabel: recentLabel, Now: now()}
	if err := render.Summary(stdout, result, res.Findings, res.NonRunningKernelImages, opts); err != nil {
		fmt.Fprintf(stderr, "write summary: %v\n", err)
		return 4
	}
	if result.Unavailable {
		return 3
	}
	return 0
}

// share renders a PNG card from the most recent persisted scan. It re-scans
// only when no scan exists, when the stored scan is corrupt (unreadable,
// internally insane, dated in the future, or failing card validation), or when
// --rescan is given; otherwise it reads the card entirely from disk with no
// pipeline call. A scan older than 24h still renders, with a staleness warning
// on stderr. An unavailable result still writes a card, then exits 3 like scan;
// card-building and write errors exit 4.
func shareCard(stdout, stderr io.Writer, rescan bool, output string) int {
	if output == "" {
		output = "hfai-card.png"
	}
	var card share.Card
	haveCard := false
	// --rescan must not touch the store at all: a broken state directory must
	// never block a fresh scan.
	if !rescan {
		sc, err := scanstore.Load()
		switch {
		case errors.Is(err, scanstore.ErrNoScan):
			// No saved scan: fall through to a fresh scan.
		case errors.Is(err, scanstore.ErrCorrupt):
			fmt.Fprintf(stderr, "stored scan is unreadable (%v); running a fresh scan\n", err)
		case err != nil:
			fmt.Fprintf(stderr, "share: %v\n", err)
			return 4
		default:
			if c, ok := storedCard(sc, stderr); ok {
				card, haveCard = c, true
			}
		}
	}
	if !haveCard {
		// Use the in-memory Scan: a save warning must not stop the card, and
		// reloading would miss a result that failed to persist.
		// share re-scans only to produce a card; the tracker cross-check is a
		// scan-command opt-in and is not wired here.
		_, _, freshScan, code := runScan(stdout, stderr, false)
		if code >= 0 {
			return code
		}
		c, err := buildCard(freshScan)
		if err != nil {
			fmt.Fprintf(stderr, "share: %v\n", err)
			return 4
		}
		card = c
	}

	scanPath, _ := scanstore.Path()
	if err := safeOutputTarget(output, scanPath); err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 4
	}
	if err := share.WriteFile(output, card); err != nil {
		fmt.Fprintf(stderr, "share: %v\n", err)
		return 4
	}
	if _, err := fmt.Fprintf(stdout, "Wrote share card to %s\n", output); err != nil {
		fmt.Fprintf(stderr, "share: write output: %v\n", err)
		return 4
	}
	if card.Unavailable {
		return 3
	}
	return 0
}

// buildCard assembles and validates the share card from a scan. Feed freshness
// is not re-evaluated here: the card reports the scan's date and the confidence
// as of that scan.
func buildCard(sc scanstore.Scan) (share.Card, error) {
	result := sc.Result
	createdAt, err := time.Parse(time.RFC3339, sc.RunAt)
	if err != nil {
		return share.Card{}, fmt.Errorf("invalid scan timestamp %q: %v", sc.RunAt, err)
	}
	verdict, err := share.VerdictFor(result.Level, result.Unavailable)
	if err != nil {
		return share.Card{}, err
	}
	card := share.Card{
		Score:       result.Score,
		Level:       result.Level,
		Verdict:     verdict,
		Confidence:  result.Confidence,
		Unavailable: result.Unavailable,
		EndOfLife:   result.EndOfLife,
		Counts:      share.SeverityCounts{Critical: result.Counts.Critical, High: result.Counts.High, Medium: result.Counts.Medium},
		HFAIVersion: sc.HFAIVersion,
		CreatedAt:   createdAt,
	}
	if err := card.Validate(); err != nil {
		return share.Card{}, err
	}
	return card, nil
}

// storedCard decides whether a loaded scan can be rendered as-is. A scan dated
// more than 5 minutes in the future, or one whose card fails validation, is
// treated as corrupt: a message is printed and a fresh scan is run instead. A
// scan older than 24h still renders, with a staleness warning. Freshness of the
// feeds is not re-checked — the card shows the confidence as of that scan.
func storedCard(sc scanstore.Scan, stderr io.Writer) (share.Card, bool) {
	createdAt, err := time.Parse(time.RFC3339, sc.RunAt)
	if err != nil {
		fmt.Fprintf(stderr, "stored scan has an invalid timestamp (%v); running a fresh scan\n", err)
		return share.Card{}, false
	}
	nowUTC := now().UTC()
	if createdAt.After(nowUTC.Add(5 * time.Minute)) {
		fmt.Fprintf(stderr, "stored scan is dated in the future; running a fresh scan\n")
		return share.Card{}, false
	}
	card, err := buildCard(sc)
	if err != nil {
		fmt.Fprintf(stderr, "stored scan is invalid (%v); running a fresh scan\n", err)
		return share.Card{}, false
	}
	if nowUTC.Sub(createdAt) > 24*time.Hour {
		fmt.Fprintf(stderr, "saved scan is from %s UTC; run hfai share --rescan for a fresh one\n", createdAt.UTC().Format("2006-01-02"))
	}
	return card, true
}

// pngSignature is the 8-byte PNG magic number.
var pngSignature = [8]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}

// safeOutputTarget refuses to write the card over anything that is not a new
// file or an existing PNG (a previous card). It rejects a directory, a symlink,
// any other non-regular file, the saved scan (by same-file identity or by
// cleaned absolute path), and any existing regular file that does not begin
// with the PNG signature. All messages start with "share:" so the caller can
// print them verbatim and exit 4.
func safeOutputTarget(output, scanPath string) error {
	absOut, err := filepath.Abs(output)
	if err != nil {
		return fmt.Errorf("share: resolve output path %q: %v", output, err)
	}
	if scanPath != "" {
		if absScan, err := filepath.Abs(scanPath); err == nil && absScan == absOut {
			return fmt.Errorf("share: refusing to overwrite the saved scan at %s", output)
		}
	}
	fi, err := os.Lstat(output)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // a new file is fine
		}
		return fmt.Errorf("share: inspect output path %q: %v", output, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("share: refusing to overwrite symlink %s", output)
	}
	if fi.IsDir() {
		return fmt.Errorf("share: output path %s is a directory", output)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("share: output path %s is not a regular file", output)
	}
	if scanPath != "" {
		if scanInfo, err := os.Stat(scanPath); err == nil && os.SameFile(fi, scanInfo) {
			return fmt.Errorf("share: refusing to overwrite the saved scan at %s", output)
		}
	}
	return requirePNGFile(output)
}

// requirePNGFile accepts an existing regular file only when its first 8 bytes
// are the PNG signature.
func requirePNGFile(output string) error {
	f, err := os.Open(output)
	if err != nil {
		return fmt.Errorf("share: open output path %q: %v", output, err)
	}
	defer f.Close()
	var sig [8]byte
	n, err := io.ReadFull(f, sig[:])
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return fmt.Errorf("share: read output path %q: %v", output, err)
	}
	if n < len(sig) || sig != pngSignature {
		return fmt.Errorf("share: refusing to overwrite non-PNG file %s", output)
	}
	return nil
}

// useColor follows NO_COLOR (any non-empty value disables color) and only
// colors a terminal.
func useColor() bool { return useColorWriter(os.Stdout) }

func useColorWriter(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func terminalWidth() int {
	if n, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && n >= 40 {
		return n
	}
	return 80
}
