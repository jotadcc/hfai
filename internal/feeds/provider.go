package feeds

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/distro"
)

// Provider is the per-family seam the design introduces (§3): each
// distribution family fills the primary-feed part of a FeedSet from its own
// sources, and the correlation engine and scorer keep consuming one normalized
// shape. BuildFeedSet selects the provider by the detected release's family, so
// adding a family is a new Provider plus a registry row, never a change to the
// engine.
//
// Enrichment (CISA KEV, NVD) is family-independent and shared (enrichShared).
// The Canonical-only steps (CVE Tracker cross-check, Launchpad remediation) run
// only in the Ubuntu provider; Debian remediation evidence comes from the
// tracker's repositories map instead (§5.5).
type Provider interface {
	// Family is "ubuntu" or "debian"; used in coverage gaps and freshness.
	Family() string
	// Build fills a FeedSet for one registry release.
	Build(ctx context.Context, c *Client, rel distro.Release, opts BuildOptions) (correlate.FeedSet, error)
}

type ubuntuProvider struct{}

func (ubuntuProvider) Family() string { return "ubuntu" }
func (ubuntuProvider) Build(ctx context.Context, c *Client, rel distro.Release, opts BuildOptions) (correlate.FeedSet, error) {
	return c.buildUbuntu(ctx, opts), nil
}

type debianProvider struct{}

func (debianProvider) Family() string { return "debian" }
func (debianProvider) Build(ctx context.Context, c *Client, rel distro.Release, opts BuildOptions) (correlate.FeedSet, error) {
	return c.buildDebian(ctx, opts), nil
}

// providerFor selects the feed provider for a family. An empty or unknown
// family resolves to Ubuntu, so a BuildOptions without a Release (the many
// Ubuntu tests) keeps its existing behaviour unchanged.
func providerFor(family string) Provider {
	if family == "debian" {
		return debianProvider{}
	}
	return ubuntuProvider{}
}

// BuildFeedSet fetches the configured feeds and assembles a correlate.FeedSet,
// selecting the provider by the detected release's family (design §3). An
// options value without a Release resolves to the Ubuntu provider, so existing
// Ubuntu callers and tests are unaffected.
func (c *Client) BuildFeedSet(ctx context.Context, opts BuildOptions) correlate.FeedSet {
	fs, _ := providerFor(opts.Release.Family).Build(ctx, c, opts.Release, opts)
	return fs
}

// buildDebian assembles the FeedSet for a Debian release from the two Debian
// primaries: the security-tracker JSON (status of record) and the Debian OSV
// archive (ranges and DSA/DLA ids). bullseye, whose tracker rows are gone, is
// built from OSV alone and carries the end-of-life notice and flag (§6); it is
// never a coverage gap on that account.
func (c *Client) buildDebian(ctx context.Context, opts BuildOptions) correlate.FeedSet {
	fs := correlate.FeedSet{
		Advisories:  map[string][]correlate.Advisory{},
		Remediation: map[string]correlate.RemediationEvidence{},
	}
	rel := opts.Release

	// A release past its security-support window is scanned normally — this is
	// never a coverage gap — but carries the release-level notice and the
	// end-of-life flag that raise the score to the MODERATE floor (internal/score)
	// and show a generic share-card marker (maintainer decision 2026-11-29, §6).
	if rel.EndOfStandardSupport != "" {
		fs.EndOfLife = true
		fs.Notices = append(fs.Notices, fmt.Sprintf("Unsupported release: security support ended on %s; newer CVEs are not assessed", rel.EndOfStandardSupport))
	}

	// Keep only rows for the installed source packages (design §4 memory
	// budget). An empty set keeps everything (used by fixture tests).
	wanted := sourcePackageSet(opts.Packages)

	// Primary: Debian OSV. Present for every release, and the only
	// Debian-published primary for bullseye.
	osvStatus := c.addDebianOSV(ctx, &fs, rel, wanted)
	fs.Primary = append(fs.Primary, correlate.PrimarySource{Name: "debian-osv", Status: osvStatus})

	// Primary: Debian security-tracker JSON (status of record), for releases that
	// still have tracker rows. bullseye (end of life) has none; its absence is
	// handled by §6, not treated as a missing primary, so the tracker is simply
	// not listed as a primary there. This is keyed on the registry end-of-life
	// flag, so a supported release always lists both primaries.
	if rel.EndOfStandardSupport == "" {
		trackerStatus := c.addDebianTracker(ctx, &fs, rel, wanted)
		fs.Primary = append(fs.Primary, correlate.PrimarySource{Name: "debian-tracker", Status: trackerStatus})
	}

	// Enrichment is family-independent (CISA KEV, NVD). The Canonical-only CVE
	// Tracker cross-check and Launchpad remediation are not run for Debian.
	c.enrichShared(ctx, &fs, opts)
	return fs
}

// addDebianOSV fetches and parses the Debian OSV archive into fs and returns
// its primary-source status. The archive is read from the cache file through an
// io.ReaderAt (ParseDebianOSVZip), never loaded whole into memory. Availability
// follows FetchFile's Freshness.Available, so valid cached data within the
// staleness window is still used when a refresh fails.
func (c *Client) addDebianOSV(ctx context.Context, fs *correlate.FeedSet, rel distro.Release, wanted map[string]bool) correlate.SourceStatus {
	path, fr, err := c.cache.FetchFile(ctx, cache.Request{
		Source:        "debian-osv",
		Name:          "debian-osv-all.zip",
		URL:           c.DebianOSVURL,
		SchemaVersion: schemaDebianOSV,
		Validate:      validateDebianOSVZip,
	})
	fs.Freshness = append(fs.Freshness, freshnessToShared(fr))
	if !fr.Available {
		return correlate.SourceStatus{Available: false, Reason: "unavailable, no usable cache"}
	}
	adv, report, perr := ParseDebianOSVZip(path, rel.OSVEcosystem, rel.Codename, wanted)
	if perr != nil {
		return correlate.SourceStatus{Available: false, Reason: "unavailable, no usable cache"}
	}
	mergeAdvisories(fs.Advisories, adv)
	fs.Coverage = append(fs.Coverage, report.Coverage...)
	st := correlate.SourceStatus{Available: true}
	if err != nil {
		st.Reason = "refresh failed, using cached data: " + err.Error()
	}
	return st
}

// addDebianTracker fetches and streams the Debian security-tracker JSON into
// fs and returns its primary-source status. The JSON is parsed with a streaming
// json.Decoder straight from the cache file, keeping only rows for the host
// codename and the wanted source packages (design §4). A document that has no
// row at all for the detected codename is treated as an unavailable primary by
// the validator, not as "no CVEs" (§3).
func (c *Client) addDebianTracker(ctx context.Context, fs *correlate.FeedSet, rel distro.Release, wanted map[string]bool) correlate.SourceStatus {
	path, fr, err := c.cache.FetchFile(ctx, cache.Request{
		Source:        "debian-tracker",
		Name:          "tracker.json",
		URL:           c.DebianTrackerURL,
		SchemaVersion: schemaDebianTracker,
		Validate:      debianTrackerValidator(rel.Codename),
	})
	fs.Freshness = append(fs.Freshness, freshnessToShared(fr))
	if !fr.Available {
		return correlate.SourceStatus{Available: false, Reason: "unavailable, no usable cache"}
	}
	f, oerr := os.Open(path)
	if oerr != nil {
		return correlate.SourceStatus{Available: false, Reason: "unavailable, no usable cache"}
	}
	defer f.Close()
	adv, perr := ParseDebianTracker(f, rel.Codename, wanted)
	if perr != nil {
		return correlate.SourceStatus{Available: false, Reason: "unavailable, no usable cache"}
	}
	mergeAdvisories(fs.Advisories, adv)
	st := correlate.SourceStatus{Available: true}
	if err != nil {
		st.Reason = "refresh failed, using cached data: " + err.Error()
	}
	return st
}

// enrichShared adds the family-independent enrichment sources (CISA KEV and
// per-CVE NVD) to fs. It is the shared tail of every provider's Build, so KEV
// and NVD behave identically for Ubuntu and Debian. Both are fail-soft: a
// failure leaves the corresponding field nil and never aborts the scan.
func (c *Client) enrichShared(ctx context.Context, fs *correlate.FeedSet, opts BuildOptions) {
	if opts.EnableKEV {
		if set, fr, err := c.FetchKEV(ctx); err == nil {
			fs.KEV = set
			fs.Freshness = append(fs.Freshness, freshnessToShared(fr))
		}
	}
	for _, cve := range opts.NVDCVEs {
		if m, _, err := c.FetchNVD(ctx, cve); err == nil {
			if fs.NVD == nil {
				fs.NVD = map[string]float64{}
			}
			for k, v := range m {
				fs.NVD[k] = v
			}
		}
	}
}

// validateDebianOSVZip confirms a freshly fetched Debian OSV blob is a readable
// zip with at least one JSON record, so a truncated or wrong-content download is
// treated as corrupt by the cache and re-fetched rather than mis-parsed.
func validateDebianOSVZip(b []byte) error {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return fmt.Errorf("feeds: debian OSV: open zip: %w", err)
	}
	for _, f := range zr.File {
		if !f.FileInfo().IsDir() && endsWithJSON(f.Name) {
			return nil
		}
	}
	return fmt.Errorf("feeds: debian OSV: archive has no JSON records")
}

// debianTrackerValidator returns a cache validator that accepts the tracker
// JSON only when it is a JSON object that actually carries the host codename.
// A document without the codename cannot establish exposure for this release, so
// it must be treated as an unavailable primary (§3), never as "no CVEs".
func debianTrackerValidator(codename string) func([]byte) error {
	key := []byte(`"` + codename + `"`)
	return func(b []byte) error {
		dec := json.NewDecoder(bytes.NewReader(b))
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("feeds: debian tracker: read opening token: %w", err)
		}
		if d, ok := tok.(json.Delim); !ok || d != '{' {
			return fmt.Errorf("feeds: debian tracker: expected a JSON object")
		}
		if !bytes.Contains(b, key) {
			return fmt.Errorf("feeds: debian tracker: no rows for %q", codename)
		}
		return nil
	}
}

func endsWithJSON(name string) bool {
	const suffix = ".json"
	return len(name) >= len(suffix) && name[len(name)-len(suffix):] == suffix
}

// sourcePackageSet turns a source-package slice into a membership set. A nil or
// empty slice yields a nil set, which the parsers read as "keep every package".
func sourcePackageSet(pkgs []string) map[string]bool {
	if len(pkgs) == 0 {
		return nil
	}
	set := make(map[string]bool, len(pkgs))
	for _, p := range pkgs {
		set[p] = true
	}
	return set
}
