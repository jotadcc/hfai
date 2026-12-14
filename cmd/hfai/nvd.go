package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/feeds"
	"github.com/jotadcc/hfai/internal/progress"
)

// Terminal detection and stdin are injected so the missing-database prompt is
// testable without a real TTY, mirroring useColor's char-device check.
var stdinReader io.Reader = os.Stdin

var stdinIsTerminal = func() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

var stderrIsTerminal = func() bool {
	fi, err := os.Stderr.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// nvdBaseStatus reports whether a usable local NVD base exists and whether it is
// stale, reading only the local cache (no network). It is a seam so tests can
// control the outcome without priming a real cache.
var nvdBaseStatus = func() (exists, stale bool) {
	c, err := cache.New(cacheConfig)
	if err != nil {
		return false, true
	}
	return feeds.NewClient(c).NVDLocalBaseStatus(now())
}

var newNVDClient = feeds.NewClient

// updateNVD runs the NVD update, writing progress and the summary to out. It is
// a seam so tests can drive it against an httptest server (or stub it).
var updateNVD = func(ctx context.Context, out io.Writer) error {
	c, err := cache.New(cacheConfig)
	if err != nil {
		return err
	}
	_, err = newNVDClient(c).UpdateNVD(ctx, feeds.NVDUpdateOptions{Now: now(), Out: out, Log: updateLog(ctx), Progress: updateProgress(ctx)})
	return err
}

type updateProgressKey struct{}
type updateLogKey struct{}

func updateLog(ctx context.Context) io.Writer {
	w, _ := ctx.Value(updateLogKey{}).(io.Writer)
	return w
}

func updateProgress(ctx context.Context) feeds.NVDProgress {
	p, _ := ctx.Value(updateProgressKey{}).(feeds.NVDProgress)
	return p
}
func withUpdateProgress(ctx context.Context, stderr io.Writer) context.Context {
	if progress.Live(stderrIsTerminal) {
		return context.WithValue(ctx, updateProgressKey{}, progress.New(stderr, true))
	}
	return ctx
}

const nvdNoBaseExplain = "No local NVD (National Vulnerability Database, run by NIST) database found. Without it, results may be imprecise.\nRunning 'hfai update' downloads the database so findings can be enriched with CVSS severity."

const nvdNoBaseNotice = "No local NVD (National Vulnerability Database, run by NIST) database; continuing without NVD severity. Run 'hfai update' to download it."

const nvdStaleNotice = "Local NVD database is stale (coverage over 8 days old); run 'hfai update' to refresh."

func nvdNoBaseGap() correlate.CoverageGap {
	return correlate.CoverageGap{Source: "nvd", Reason: "no local database; results may be imprecise. Run 'hfai update' to download it so findings can be enriched with severity.", Advisory: true}
}

func nvdStaleGap() correlate.CoverageGap {
	return correlate.CoverageGap{Source: "nvd", Reason: "local database is stale (coverage over 8 days old); run 'hfai update' to refresh.", Advisory: true}
}

// applyNVD decides whether NVD severity enrichment runs for this scan and
// handles the missing-database flow. Scan never fetches NVD itself: enrichment
// reads only the local base, and the only way this path touches the network is
// the explicit update it may run (on --update, or on an interactive yes). When
// no base exists and none is produced, it leaves findings at the uncertainty
// floor and records an advisory coverage notice (surfaced in the terminal
// summary, notes and --json coverage); it never aborts the scan.
func applyNVD(ctx context.Context, stdout, stderr io.Writer, res *correlate.Result, enrich func(context.Context, *correlate.Result), opts scanNVDOptions) {
	_ = stdout // update output is kept off stdout; stdout stays reserved for scan/JSON
	if opts.noNVD {
		// --no-nvd: never prompt, never enrich, never download.
		return
	}
	exists, stale := nvdBaseStatus()
	if !exists {
		asked, yes := false, opts.update
		if !opts.update {
			asked, yes = askNVDUpdate(stderr, opts.jsonOutput)
		}
		if yes {
			updateCtx := ctx
			if !opts.quiet && !opts.jsonOutput {
				updateCtx = withUpdateProgress(ctx, stderr)
			}
			if err := updateNVD(updateCtx, stderr); err != nil {
				if errors.Is(err, feeds.ErrNVDUpdateInProgress) {
					fmt.Fprintf(stderr, "%v Continuing without NVD.\n", err)
				} else {
					fmt.Fprintf(stderr, "hfai update failed: %v; continuing without NVD\n", err)
				}
				res.Coverage = append(res.Coverage, nvdNoBaseGap())
				return
			}
			exists, stale = true, false
		} else {
			if !asked {
				fmt.Fprintln(stderr, nvdNoBaseNotice)
			}
			res.Coverage = append(res.Coverage, nvdNoBaseGap())
			return
		}
	}
	if stale {
		fmt.Fprintln(stderr, nvdStaleNotice)
		res.Coverage = append(res.Coverage, nvdStaleGap())
	}
	// Collect before streaming the NVD index so peak RSS stays at the correlation
	// peak rather than growing by the GC headroom.
	runtime.GC()
	enrich(ctx, res)
}

// askNVDUpdate prompts (on stderr) for an on-demand update, returning whether a
// prompt was shown and the user's answer. It prompts only when stdin and stderr
// are terminals and the mode is not --json; otherwise it does not ask.
func askNVDUpdate(stderr io.Writer, jsonOutput bool) (asked, yes bool) {
	if jsonOutput || !stdinIsTerminal() || !stderrIsTerminal() {
		return false, false
	}
	fmt.Fprintln(stderr, nvdNoBaseExplain)
	fmt.Fprint(stderr, "Run it now? [y/N]: ")
	line, _ := bufio.NewReader(stdinReader).ReadString('\n')
	ans := strings.ToLower(strings.TrimSpace(line))
	return true, ans == "y" || ans == "yes"
}

// updateCommand implements `hfai update`: it downloads or refreshes the local
// NVD database, printing status to stderr and the final result to stdout. It exits non-zero
// when the update fails, including when an existing base remains usable.
func updateCommand(stdout, stderr io.Writer, full bool) int {
	runUpdate := updateNVD
	if full {
		runUpdate = func(ctx context.Context, out io.Writer) error {
			c, err := cache.New(cacheConfig)
			if err != nil {
				return err
			}
			_, err = newNVDClient(c).UpdateNVD(ctx, feeds.NVDUpdateOptions{Now: now(), Out: out, Log: updateLog(ctx), Full: true, Progress: updateProgress(ctx)})
			return err
		}
	}
	counted := &updateOutput{Writer: stdout}
	if err := runUpdate(withUpdateProgress(context.WithValue(context.Background(), updateLogKey{}, stderr), stderr), counted); err != nil {
		fmt.Fprintf(stderr, "update: %v\n", err)
		return 1
	}
	if counted.bytes == 0 {
		fmt.Fprintln(stdout, "NVD update complete.")
	}
	return 0
}

type updateOutput struct {
	io.Writer
	bytes int
}

func (w *updateOutput) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.bytes += n
	return n, err
}
