// Command gen-examples renders the files under examples/ by driving the real
// internal/render and internal/share packages against a synthetic fixture.
// It uses the same examplefixture.Sample() as internal/render/render_test.go,
// with a Debian distribution to demonstrate update guidance. It makes no
// network calls and inspects no host state.
//
// Run with: go run ./hack/gen-examples
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/examplefixture"
	"github.com/jotadcc/hfai/internal/render"
	"github.com/jotadcc/hfai/internal/score"
	"github.com/jotadcc/hfai/internal/share"
)

func main() {
	dir := "examples"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fail(err)
	}
	fs, res := examplefixture.Sample()

	if err := writeSummary(filepath.Join(dir, "summary.txt"), res, fs, render.Options{Width: 80, Now: examplefixture.Now}); err != nil {
		fail(err)
	}
	if err := writeSummary(filepath.Join(dir, "summary-detailed.txt"), res, fs, render.Options{Width: 80, Now: examplefixture.Now, Detailed: true}); err != nil {
		fail(err)
	}
	if err := writeSummary(filepath.Join(dir, "summary-recent.txt"), res, fs, render.Options{Width: 80, Now: examplefixture.Now, Recent: 7 * 24 * time.Hour, RecentLabel: "7d"}); err != nil {
		fail(err)
	}

	verdict, err := share.VerdictFor(res.Level, res.Unavailable)
	if err != nil {
		fail(err)
	}
	card := share.Card{
		Score:       res.Score,
		Level:       res.Level,
		Verdict:     verdict,
		Confidence:  res.Confidence,
		Unavailable: res.Unavailable,
		Example:     true,
		Counts:      share.SeverityCounts{Critical: res.Counts.Critical, High: res.Counts.High, Medium: res.Counts.Medium},
		HFAIVersion: "dev",
		CreatedAt:   examplefixture.Now,
	}
	if err := share.WriteFile(filepath.Join(dir, "share-card.png"), card); err != nil {
		fail(err)
	}
	fmt.Println("wrote", dir)
}

func writeSummary(path string, res score.Result, fs []correlate.Finding, opts render.Options) error {
	opts.Distro = "debian"
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return render.Summary(f, res, fs, nil, opts)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
