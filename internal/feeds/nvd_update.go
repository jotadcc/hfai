package feeds

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"
)

// NVD yearly CVE 2.0 feeds begin at 2002. hfai update downloads every published
// yearly feed from this year through the current calendar year inclusive, plus
// any later year it discovers by probing the .meta (see discoverNVDYears).
const nvdFirstYear = 2002

// nvdModifiedWindow is the NVD "modified" feed coverage window: when the last
// successful update is within it, an update applies the modified/recent feeds
// incrementally instead of re-checking every yearly feed.
const nvdModifiedWindow = 8 * 24 * time.Hour

// nvdProbeLimit bounds how many years past the current one are probed, so a
// server that answers every .meta with 200 cannot loop forever.
const nvdProbeLimit = 25

const (
	nvdStateSchema   = 1
	nvdOverlaySchema = 1
	nvdStateName     = "update-state.json"
	nvdOverlayName   = "modified-overlay.jsonl"
)

// NVDUpdateState is the schema-versioned record hfai update keeps under the NVD
// cache dir: when the last successful update ran, which years are present, and
// the modified/recent feed hashes needed to decide whether an incremental update
// has anything to apply.
type NVDUpdateState struct {
	SchemaVersion int               `json:"schema_version"`
	LastUpdate    string            `json:"last_update"`
	Years         []string          `json:"years"`
	ModifiedHash  string            `json:"modified_hash,omitempty"`
	RecentHash    string            `json:"recent_hash,omitempty"`
	PendingPrune  map[string]string `json:"pending_prune,omitempty"`
}

// NVDUpdateOptions configures UpdateNVD. Now is injected so updates are testable
// without a real clock; Out receives the human-readable progress and summary
// (defaults to io.Discard).
type NVDUpdateOptions struct {
	Now time.Time
	Out io.Writer
}

// NVDUpdateSummary reports what an update did. It is returned for callers that
// want the structured outcome; UpdateNVD also prints a readable summary to Out.
type NVDUpdateSummary struct {
	Incremental     bool
	UpToDate        bool
	YearsUpdated    []string
	YearsUnchanged  []string
	YearsFailed     []string
	EstimatedBytes  int64
	BytesDownloaded int64
	CachePath       string
}

// UpdateNVD downloads or refreshes the local NVD yearly feeds, choosing the
// cheapest path that is still correct:
//
//   - cold (no usable local base): discover every year, fetch all .meta, print
//     the estimated download size (sum of gzSize), then download each year with
//     the existing validated/atomic/last-known-good guarantees and build the
//     compact per-year index.
//   - incremental (local base, last update within the 8-day modified window):
//     apply the modified (and recent) feed as an overlay onto the local data
//     without re-downloading unchanged yearly feeds; report "already up to date"
//     and download nothing when the modified/recent descriptors are unchanged.
//   - stale (local base, last update older than 8 days): re-check every year's
//     .meta and re-download only the changed ones, plus any newly published year.
//
// It never fails the whole command when a usable base remains: a complete
// failure with no usable base returns an error (the command exits non-zero).
func (c *Client) UpdateNVD(ctx context.Context, opts NVDUpdateOptions) (NVDUpdateSummary, error) {
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	cachePath := c.nvdCachePath()
	cachedYears := c.presentNVDYears()
	state, _ := c.loadNVDState()
	state = c.applyPendingNVDPrune(ctx, out, state)

	if len(cachedYears) > 0 && state != nil && state.LastUpdate != "" && c.nvdStatedYearsPresent(state.Years) {
		if last, err := time.Parse(time.RFC3339, state.LastUpdate); err == nil && now.Sub(last) <= nvdModifiedWindow {
			_, oerr := c.loadNVDOverlay()
			missingAppliedOverlay := state.ModifiedHash != "" && !c.nvdOverlayPresent()
			if oerr != nil || missingAppliedOverlay {
				// A missing or corrupt overlay cannot be rebuilt from the 8-day
				// modified feed alone; older incremental changes may have aged out
				// of it. Refresh yearly feeds first, then rebuild the overlay.
				// If the yearly refresh is incomplete, do not stamp LastUpdate.
				reason := "is missing"
				if oerr != nil {
					reason = oerr.Error()
				}
				fmt.Fprintf(out, "NVD database: incremental overlay %s; refreshing yearly feeds and rebuilding it\n", reason)
				_ = c.clearNVDOverlay()
				summary, _ := c.refreshNVDYearList(ctx, out, now, cachedYears, cachePath, false, false)
				if len(c.presentNVDYears()) == 0 {
					return summary, fmt.Errorf("feeds: NVD update left no usable database")
				}
				if len(summary.YearsFailed) > 0 {
					// Do not write an overlay from only the current 8-day modified
					// feed: a present overlay would skip recovery on the next
					// update and could leave LastUpdate advanced without retrying
					// the failed year. Leave the overlay absent until a complete
					// yearly refresh can be followed by a rebuild.
					fmt.Fprintf(out, "  warning: yearly refresh incomplete; not rebuilding the incremental overlay or updating the last-update timestamp\n")
					return summary, nil
				}
			}
			return c.incrementalNVD(ctx, out, now, state, cachedYears, cachePath, true)
		}
	}
	return c.fullNVD(ctx, out, now, cachedYears, cachePath, len(cachedYears) == 0)
}

func (c *Client) nvdCachePath() string {
	return filepath.Join(c.cache.Root(), "nvd")
}

// fullNVD runs the cold path (cold == true) and the stale (>8-day) path. Both
// discover the year list, fetch every .meta, and download only the years that
// are new or whose content hash changed; cold has no stored hashes, so it
// downloads every year.
func (c *Client) fullNVD(ctx context.Context, out io.Writer, now time.Time, cachedYears []string, cachePath string, cold bool) (NVDUpdateSummary, error) {
	summary := NVDUpdateSummary{CachePath: cachePath}
	years, derr := c.discoverNVDYears(ctx, now, cachedYears)
	if len(years) == 0 {
		if derr == nil {
			derr = errNoLocalNVDBase
		}
		return summary, fmt.Errorf("feeds: NVD update: no years to download: %w", derr)
	}
	return c.refreshNVDYearList(ctx, out, now, years, cachePath, cold, true)
}

// refreshNVDYearList confirms each listed year via a fresh .meta and
// re-downloads those that are new or whose primary blob is missing or stale.
// Overlay recovery passes only already-cached years so it does not treat
// unpublished (or not-yet-cached) years as a failed refresh.
func (c *Client) refreshNVDYearList(ctx context.Context, out io.Writer, now time.Time, years []string, cachePath string, cold bool, commitState bool) (NVDUpdateSummary, error) {
	summary := NVDUpdateSummary{CachePath: cachePath}

	metas := map[string]nvdMeta{}
	var toDownload []string
	for _, y := range years {
		m, ok := c.fetchNVDMeta(ctx, "nvdcve-2.0-"+y)
		if !ok {
			// A missing descriptor is not confirmation that the year is current,
			// even when a previous blob is still usable. Count it as failed so we
			// do not stamp LastUpdate or drop the overlay over an incomplete refresh.
			summary.YearsFailed = append(summary.YearsFailed, y)
			continue
		}
		metas[y] = m
		stored, have := c.cache.CachedContentHash(nvdYearRequest(c, y))
		// A matching sidecar is not enough: a missing or corrupt blob must be
		// re-downloaded, not treated as unchanged.
		if cold || !have || stored != m.hash || !c.cache.HasPrimary(nvdYearRequest(c, y)) {
			toDownload = append(toDownload, y)
			summary.EstimatedBytes += m.gzSize
		} else {
			summary.YearsUnchanged = append(summary.YearsUnchanged, y)
		}
	}

	fmt.Fprintf(out, "NVD database: %d of %d yearly feeds to download (about %s) into %s\n", len(toDownload), len(years), humanBytes(summary.EstimatedBytes), cachePath)
	prev, _ := c.loadNVDState()
	pending := copyPendingPrune(nil)
	if prev != nil {
		pending = copyPendingPrune(prev.PendingPrune)
	}
	for _, y := range toDownload {
		pending[y] = metas[y].hash
	}
	// Record the expected blob hash before replacing any year so a crash
	// between the write and overlay reconciliation cannot leave a stale
	// overlay entry overriding the new yearly score. If the process stops
	// before the blob is replaced, the stored hash will not match and
	// enrichment keeps the overlay.
	if len(toDownload) > 0 {
		yearsForState := c.presentNVDYears()
		if prev != nil && len(prev.Years) > 0 && len(yearsForState) == 0 {
			yearsForState = prev.Years
		}
		_ = c.saveNVDStateKeepingStamp(prev, yearsForState, pending)
	}
	for i, y := range toDownload {
		fmt.Fprintf(out, "  [%d/%d] %s (%s) ... ", i+1, len(toDownload), y, humanBytes(metas[y].gzSize))
		_, _, err := c.FetchNVDYearForUpdate(ctx, y, nil)
		if err != nil {
			// Last-known-good (err != nil but a blob remains) is not a successful
			// refresh: the year must be retried, and the overlay must be kept.
			summary.YearsFailed = append(summary.YearsFailed, y)
			fmt.Fprintf(out, "failed: %v\n", err)
			continue
		}
		summary.YearsUpdated = append(summary.YearsUpdated, y)
		summary.BytesDownloaded += metas[y].gzSize
		fmt.Fprintln(out, "done")
	}

	present := c.presentNVDYears()
	if len(present) == 0 {
		return summary, fmt.Errorf("feeds: NVD update left no usable database")
	}
	toPrune := nvdUniqueYears(append(summary.YearsUpdated, c.pendingPruneDue(&NVDUpdateState{PendingPrune: pending})...))
	complete := commitState && len(summary.YearsFailed) == 0
	if len(toPrune) > 0 || complete {
		// Always drop overlay entries for years whose blob was replaced
		// (including a previous partial run recorded in PendingPrune). A
		// complete refresh then reapplies the current modified feed and may
		// advance LastUpdate. A write failure keeps PendingPrune without
		// moving LastUpdate, so the next run retries the prune.
		modHash, recHash, werr := c.reconcileOverlayAfterYearlyRefresh(ctx, out, toPrune, complete)
		if werr != nil {
			fmt.Fprintf(out, "  warning: could not update the incremental overlay (%v); not updating the last-update timestamp\n", werr)
			_ = c.saveNVDStateKeepingStamp(prev, present, pending)
		} else if complete {
			st := &NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.UTC().Format(time.RFC3339), Years: present}
			if modHash != "" {
				st.ModifiedHash = modHash
				st.RecentHash = recHash
			}
			_ = c.saveNVDState(st)
		} else {
			fmt.Fprintf(out, "  warning: refresh incomplete; keeping the previous update timestamp\n")
			for _, y := range toPrune {
				delete(pending, y)
			}
			for _, y := range summary.YearsFailed {
				delete(pending, y)
			}
			_ = c.saveNVDStateKeepingStamp(prev, present, pending)
		}
	} else if !complete {
		fmt.Fprintf(out, "  warning: refresh incomplete; keeping the previous update timestamp and incremental overlay\n")
	}
	c.printNVDSummary(out, summary)
	return summary, nil
}

// reconcileOverlayAfterYearlyRefresh drops incremental overlay entries for
// years in pruneYears (replaced yearly blobs). When reapply is true it also
// reapplies the current modified (and recent) feed. It returns the applied
// feed hashes when the modified feed could be fetched, and a non-nil error
// if the overlay could not be persisted.
func (c *Client) reconcileOverlayAfterYearlyRefresh(ctx context.Context, out io.Writer, pruneYears []string, reapply bool) (modHash, recHash string, err error) {
	overlay, oerr := c.loadNVDOverlay()
	if oerr != nil {
		fmt.Fprintf(out, "  existing overlay unreadable (%v); rebuilding from the modified feed\n", oerr)
		overlay = map[string]*NVDSeverity{}
	}
	if overlay == nil {
		overlay = map[string]*NVDSeverity{}
	}
	drop := map[string]bool{}
	for _, y := range pruneYears {
		drop[y] = true
	}
	for id := range overlay {
		if m := nvdCVEYear.FindStringSubmatch(id); m != nil && drop[m[1]] {
			delete(overlay, id)
		}
	}
	if reapply {
		modMeta, ok := c.fetchNVDMeta(ctx, "nvdcve-2.0-modified")
		if ok {
			if ups, rej, ferr := c.fetchNVDModified(ctx, "nvdcve-2.0-modified", modMeta); ferr == nil {
				recMeta, recOK := c.fetchNVDMeta(ctx, "nvdcve-2.0-recent")
				if recOK {
					if rups, rrej, rerr := c.fetchNVDModified(ctx, "nvdcve-2.0-recent", recMeta); rerr == nil {
						ups, rej = mergeNVDOverlayDeltas(rups, rrej, ups, rej)
					}
				}
				for cve, s := range ups {
					score := s
					overlay[cve] = &score
				}
				for _, cve := range rej {
					overlay[cve] = nil
				}
				modHash = modMeta.hash
				recHash = nvdRecentHash(recOK, recMeta)
			}
		}
	}
	// An empty overlay is still written when the modified feed was applied, so
	// a present file with ModifiedHash means "nothing to layer", not "missing
	// applied overlay" (which would skip yearly scores on scan).
	if len(overlay) == 0 && modHash == "" {
		if cerr := c.clearNVDOverlay(); cerr != nil && !errors.Is(cerr, os.ErrNotExist) {
			return "", "", cerr
		}
		return "", "", nil
	}
	if werr := c.writeNVDOverlay(overlay); werr != nil {
		fmt.Fprintf(out, "  could not persist the overlay (%v)\n", werr)
		return modHash, recHash, werr
	}
	return modHash, recHash, nil
}

// applyPendingNVDPrune retries overlay prunes for years whose current blob
// hash matches the hash recorded in PendingPrune (the replacement already
// landed). Unmatched entries are left in place: they mean the download did
// not finish, and enrichment must keep the overlay.
func (c *Client) applyPendingNVDPrune(ctx context.Context, out io.Writer, state *NVDUpdateState) *NVDUpdateState {
	if state == nil || len(state.PendingPrune) == 0 {
		return state
	}
	due := c.pendingPruneDue(state)
	if len(due) == 0 {
		return state
	}
	if _, _, err := c.reconcileOverlayAfterYearlyRefresh(ctx, out, due, false); err != nil {
		fmt.Fprintf(out, "  warning: pending overlay prune still failed (%v)\n", err)
		return state
	}
	for _, y := range due {
		delete(state.PendingPrune, y)
	}
	if len(state.PendingPrune) == 0 {
		state.PendingPrune = nil
	}
	_ = c.saveNVDState(state)
	return state
}

func (c *Client) nvdStateWithPending(st *NVDUpdateState, pending map[string]string) *NVDUpdateState {
	if st != nil {
		st.PendingPrune = copyPendingPrune(pending)
	}
	return st
}

// saveNVDStateKeepingStamp rewrites state without advancing LastUpdate, used
// after a partial yearly refresh or a failed overlay write.
func (c *Client) saveNVDStateKeepingStamp(prev *NVDUpdateState, years []string, pending map[string]string) error {
	st := &NVDUpdateState{SchemaVersion: nvdStateSchema, Years: years, PendingPrune: copyPendingPrune(pending)}
	if prev != nil {
		st.LastUpdate = prev.LastUpdate
		st.ModifiedHash = prev.ModifiedHash
		st.RecentHash = prev.RecentHash
	}
	return c.saveNVDState(st)
}

// pendingPruneDue returns years in PendingPrune whose on-disk blob already
// matches the recorded hash, so the overlay entry is now stale.
func (c *Client) pendingPruneDue(state *NVDUpdateState) []string {
	if state == nil {
		return nil
	}
	var out []string
	for y, want := range state.PendingPrune {
		have, ok := c.cache.CachedContentHash(nvdYearRequest(c, y))
		if ok && have == want {
			out = append(out, y)
		}
	}
	sort.Strings(out)
	return out
}

func copyPendingPrune(src map[string]string) map[string]string {
	if len(src) == 0 {
		return map[string]string{}
	}
	out := make(map[string]string, len(src))
	for y, h := range src {
		if y != "" && h != "" {
			out[y] = h
		}
	}
	return out
}

func nvdUniqueYears(years []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, y := range years {
		if y == "" || seen[y] {
			continue
		}
		seen[y] = true
		out = append(out, y)
	}
	sort.Strings(out)
	return out
}

// incrementalNVD applies the modified (and recent) feed onto the local base
// without re-downloading unchanged yearly feeds. If the descriptors are
// unchanged and the local indexes are intact it downloads nothing and reports
// the database already up to date.
func (c *Client) incrementalNVD(ctx context.Context, out io.Writer, now time.Time, state *NVDUpdateState, cachedYears []string, cachePath string, commitState bool) (NVDUpdateSummary, error) {
	summary := NVDUpdateSummary{Incremental: true, CachePath: cachePath, YearsUnchanged: cachedYears}

	modMeta, ok := c.fetchNVDMeta(ctx, "nvdcve-2.0-modified")
	if !ok {
		// Keep the existing, still-usable base rather than failing the command.
		fmt.Fprintf(out, "NVD database: could not fetch the modified feed; keeping the existing database in %s\n", cachePath)
		return summary, nil
	}
	recMeta, recOK := c.fetchNVDMeta(ctx, "nvdcve-2.0-recent")

	unchanged := modMeta.hash == state.ModifiedHash && (!recOK || recMeta.hash == state.RecentHash)
	if unchanged && c.nvdBaseIntact(cachedYears) && c.nvdOverlayPresent() {
		summary.UpToDate = true
		fmt.Fprintf(out, "NVD database is already up to date; nothing to download (%s).\n", cachePath)
		if commitState {
			_ = c.saveNVDState(c.nvdStateWithPending(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.UTC().Format(time.RFC3339), Years: cachedYears, ModifiedHash: modMeta.hash, RecentHash: nvdRecentHash(recOK, recMeta)}, state.PendingPrune))
		}
		return summary, nil
	}

	fmt.Fprintf(out, "NVD database: applying the modified feed (about %s)\n", humanBytes(modMeta.gzSize))
	ups, rej, err := c.fetchNVDModified(ctx, "nvdcve-2.0-modified", modMeta)
	if err != nil {
		fmt.Fprintf(out, "  modified feed unusable (%v); keeping the existing database\n", err)
		return summary, nil
	}
	summary.BytesDownloaded += modMeta.gzSize
	if recOK {
		if rups, rrej, rerr := c.fetchNVDModified(ctx, "nvdcve-2.0-recent", recMeta); rerr == nil {
			summary.BytesDownloaded += recMeta.gzSize
			// Recent is a cheap extra. Modified is the 8-day source of truth
			// and must win on overlapping records so an older recent snapshot
			// cannot replace a newer modified score or rejection.
			ups, rej = mergeNVDOverlayDeltas(rups, rrej, ups, rej)
		}
	}

	// Download any year a modified/recent record belongs to that is not cached
	// yet, so its full index exists before the overlay layers on top. Print the
	// estimated size (sum of .meta gzSize) and per-file progress first.
	var missingYears []string
	missingMeta := map[string]nvdMeta{}
	var missingEst int64
	for y := range nvdRecordYears(ups, rej) {
		if c.hasNVDYearBlob(y) || !c.yearInUpdateRange(y, now) {
			continue
		}
		m, ok := c.fetchNVDMeta(ctx, "nvdcve-2.0-"+y)
		if !ok {
			summary.YearsFailed = append(summary.YearsFailed, y)
			continue
		}
		missingYears = append(missingYears, y)
		missingMeta[y] = m
		missingEst += m.gzSize
	}
	sort.Strings(missingYears)
	if len(missingYears) > 0 {
		fmt.Fprintf(out, "  downloading %d new yearly feed(s) (about %s)\n", len(missingYears), humanBytes(missingEst))
		summary.EstimatedBytes += missingEst
		for i, y := range missingYears {
			fmt.Fprintf(out, "  [%d/%d] %s (%s) ... ", i+1, len(missingYears), y, humanBytes(missingMeta[y].gzSize))
			_, _, e := c.FetchNVDYearForUpdate(ctx, y, nil)
			if e != nil {
				summary.YearsFailed = append(summary.YearsFailed, y)
				fmt.Fprintf(out, "failed: %v\n", e)
				continue
			}
			summary.YearsUpdated = append(summary.YearsUpdated, y)
			summary.BytesDownloaded += missingMeta[y].gzSize
			fmt.Fprintln(out, "done")
		}
	}

	overlay, err := c.loadNVDOverlay()
	if err != nil {
		fmt.Fprintf(out, "  existing overlay unreadable (%v); rebuilding from the modified feed\n", err)
		overlay = map[string]*NVDSeverity{}
	}
	if overlay == nil {
		overlay = map[string]*NVDSeverity{}
	}
	for cve, s := range ups {
		score := s
		overlay[cve] = &score
	}
	for _, cve := range rej {
		overlay[cve] = nil
	}
	if werr := c.writeNVDOverlay(overlay); werr != nil {
		fmt.Fprintf(out, "  could not persist the overlay (%v); keeping the existing database\n", werr)
		return summary, nil
	}

	present := c.presentNVDYears()
	summary.YearsUnchanged = present
	fmt.Fprintf(out, "Applied %d severity updates and %d rejections from the modified feed.\n", len(ups), len(rej))
	if commitState && len(summary.YearsFailed) == 0 {
		_ = c.saveNVDState(c.nvdStateWithPending(&NVDUpdateState{SchemaVersion: nvdStateSchema, LastUpdate: now.UTC().Format(time.RFC3339), Years: present, ModifiedHash: modMeta.hash, RecentHash: nvdRecentHash(recOK, recMeta)}, state.PendingPrune))
	} else {
		fmt.Fprintf(out, "  warning: refresh incomplete; not updating the last-update timestamp\n")
	}
	c.printNVDSummary(out, summary)
	return summary, nil
}

func nvdRecentHash(ok bool, m nvdMeta) string {
	if !ok {
		return ""
	}
	return m.hash
}

// discoverNVDYears returns the full sorted year list: 2002 through the current
// calendar year, every year already cached, and any later year NVD has published
// (discovered by probing .meta for currentYear+1, +2, ... until one is missing).
func (c *Client) discoverNVDYears(ctx context.Context, now time.Time, cachedYears []string) ([]string, error) {
	set := map[int]bool{}
	cur := now.Year()
	for y := nvdFirstYear; y <= cur; y++ {
		set[y] = true
	}
	for _, cy := range cachedYears {
		if n, err := strconv.Atoi(cy); err == nil {
			set[n] = true
		}
	}
	for y := cur + 1; y <= cur+nvdProbeLimit; y++ {
		if _, ok := c.fetchNVDMeta(ctx, "nvdcve-2.0-"+strconv.Itoa(y)); !ok {
			break
		}
		set[y] = true
	}
	years := make([]string, 0, len(set))
	for y := range set {
		years = append(years, strconv.Itoa(y))
	}
	sort.Strings(years)
	return years, nil
}

// fetchNVDMeta fetches and parses one feed's .meta descriptor over the network
// (no caching). ok is false on any non-200 status, transport error or unparsable
// descriptor, which is how year probing detects a not-yet-published year.
func (c *Client) fetchNVDMeta(ctx context.Context, name string) (nvdMeta, bool) {
	url := trimSlash(c.NVDFeedURL) + "/" + name + ".meta"
	body, status, err := c.cache.Get(ctx, "nvd", url, 0)
	if err != nil || status != 200 {
		return nvdMeta{}, false
	}
	m, perr := parseNVDMeta(body)
	if perr != nil {
		return nvdMeta{}, false
	}
	return m, true
}

// fetchNVDModified downloads and validates the modified/recent feed body (gzip
// size, uncompressed size, SHA-256, complete JSON parse) and returns the CVSS
// upserts and the Rejected CVE ids. The body is never persisted as a yearly
// blob; its effect lives in the overlay.
func (c *Client) fetchNVDModified(ctx context.Context, name string, m nvdMeta) (map[string]NVDSeverity, []string, error) {
	url := trimSlash(c.NVDFeedURL) + "/" + name + ".json.gz"
	body, status, err := c.cache.Get(ctx, "nvd", url, c.NVDUpdateTimeout)
	if err != nil || status != 200 {
		if err == nil {
			err = fmt.Errorf("HTTP %d", status)
		}
		return nil, nil, err
	}
	return parseNVDModified(body, &m)
}

// parseNVDModified validates the modified/recent gzip against its descriptor and
// returns the scored upserts and the Rejected ids.
func parseNVDModified(b []byte, m *nvdMeta) (map[string]NVDSeverity, []string, error) {
	if m != nil && int64(len(b)) != m.gzSize {
		return nil, nil, fmt.Errorf("NVD gzip size mismatch")
	}
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, nil, err
	}
	defer gz.Close()
	h := sha256.New()
	count := &countReader{r: io.TeeReader(gz, h)}
	ups := map[string]NVDSeverity{}
	var rej []string
	err = parseNVDRecords(count, func(id, status string, score NVDSeverity, hasScore bool) error {
		if status == "Rejected" || !hasScore {
			// Rejected CVEs and records that no longer carry a usable CVSS must
			// drop any previously cached score; leaving the old value in place
			// would report severity NVD has withdrawn.
			rej = append(rej, id)
			return nil
		}
		ups[id] = score
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if m != nil && (count.n != m.size || hex.EncodeToString(h.Sum(nil)) != m.hash) {
		return nil, nil, fmt.Errorf("NVD uncompressed size or checksum mismatch")
	}
	return ups, rej, nil
}

// mergeNVDOverlayDeltas applies overUps/overRej on top of baseUps/baseRej.
// A CVE appears in at most one of the returned maps: a later upsert removes
// an earlier rejection and a later rejection removes an earlier upsert.
func mergeNVDOverlayDeltas(baseUps map[string]NVDSeverity, baseRej []string, overUps map[string]NVDSeverity, overRej []string) (map[string]NVDSeverity, []string) {
	rej := map[string]bool{}
	for _, id := range baseRej {
		rej[id] = true
	}
	ups := map[string]NVDSeverity{}
	for id, s := range baseUps {
		ups[id] = s
		delete(rej, id)
	}
	for id, s := range overUps {
		ups[id] = s
		delete(rej, id)
	}
	for _, id := range overRej {
		rej[id] = true
		delete(ups, id)
	}
	outRej := make([]string, 0, len(rej))
	for id := range rej {
		outRej = append(outRej, id)
	}
	sort.Strings(outRej)
	return ups, outRej
}

// nvdRecordYears returns the set of CVE years appearing in the upserts and
// rejections.
func nvdRecordYears(ups map[string]NVDSeverity, rej []string) map[string]bool {
	out := map[string]bool{}
	add := func(cve string) {
		if mm := nvdCVEYear.FindStringSubmatch(cve); mm != nil {
			out[mm[1]] = true
		}
	}
	for cve := range ups {
		add(cve)
	}
	for _, cve := range rej {
		add(cve)
	}
	return out
}

// yearInUpdateRange reports whether a year is one hfai update would ever manage:
// 2002 through the probe horizon past the current year. It guards the
// download-missing-year step against a malformed CVE id.
func (c *Client) yearInUpdateRange(year string, now time.Time) bool {
	n, err := strconv.Atoi(year)
	return err == nil && n >= nvdFirstYear && n <= now.Year()+nvdProbeLimit
}

// nvdBaseIntact reports whether every cached year still has a readable meta
// sidecar, so "already up to date" is not claimed over a damaged base. A
// damaged blob is still recoverable (enrichment rebuilds its index), so this is
// a light check, not a full parse.
// nvdOverlayPresent reports whether the incremental overlay file exists. A
// previously applied incremental update (state.ModifiedHash set) that later
// lost its overlay must not be treated as already up to date.
func (c *Client) nvdOverlayPresent() bool {
	f, err := c.cache.ReadDerived("nvd", nvdOverlayName)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

func (c *Client) nvdBaseIntact(years []string) bool {
	for _, y := range years {
		if !c.hasNVDYearBlob(y) {
			return false
		}
	}
	if _, err := c.loadNVDOverlay(); err != nil {
		return false
	}
	return true
}

// nvdStatedYearsPresent reports whether every year recorded in the update-state
// still has a checksum-validated local blob. A missing year forces a full
// refresh instead of an incremental one that would never see it.
func (c *Client) nvdStatedYearsPresent(stated []string) bool {
	for _, y := range stated {
		if !c.hasNVDYearBlob(y) {
			return false
		}
	}
	return true
}

func (c *Client) printNVDSummary(out io.Writer, s NVDUpdateSummary) {
	fmt.Fprintf(out, "NVD update complete: %d updated, %d unchanged, %d failed; %s downloaded; cache %s\n",
		len(s.YearsUpdated), len(s.YearsUnchanged), len(s.YearsFailed), humanBytes(s.BytesDownloaded), s.CachePath)
	if len(s.YearsFailed) > 0 {
		fmt.Fprintf(out, "  warning: years not refreshed: %v\n", s.YearsFailed)
	}
}

// --- update-state and overlay persistence -----------------------------------

func (c *Client) loadNVDState() (*NVDUpdateState, error) {
	f, err := c.cache.ReadDerived("nvd", nvdStateName)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var st NVDUpdateState
	if err := json.NewDecoder(f).Decode(&st); err != nil {
		return nil, err
	}
	if st.SchemaVersion != nvdStateSchema {
		return nil, fmt.Errorf("feeds: NVD update-state schema %d != %d", st.SchemaVersion, nvdStateSchema)
	}
	return &st, nil
}

func (c *Client) saveNVDState(st *NVDUpdateState) error {
	return c.cache.WriteDerived("nvd", nvdStateName, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	})
}

type nvdOverlayLine struct {
	Schema   int          `json:"schema,omitempty"`
	Source   string       `json:"source,omitempty"`
	ID       string       `json:"id,omitempty"`
	Score    *NVDSeverity `json:"severity,omitempty"`
	Rejected bool         `json:"rejected,omitempty"`
	Count    int          `json:"count,omitempty"`
	Checksum string       `json:"checksum,omitempty"`
}

// errCorruptNVDOverlay is returned when the overlay file exists but does not
// validate. Callers must not treat that as "no overlay" (which would silently
// restore older yearly scores the overlay had withdrawn).
var errCorruptNVDOverlay = errors.New("corrupt NVD incremental overlay")

// loadNVDOverlay reads the modified/recent overlay into a map of CVE id to a
// severity (upsert) or nil (rejected/withdrawn: the finding carries no NVD
// severity). A missing overlay yields an empty map and no error. A present but
// unreadable or invalid overlay returns errCorruptNVDOverlay.
func (c *Client) loadNVDOverlay() (map[string]*NVDSeverity, error) {
	out := map[string]*NVDSeverity{}
	f, err := c.cache.ReadDerived("nvd", nvdOverlayName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return nil, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 4096), 1024*1024)
	h := sha256.New()
	count := 0
	first, ended := true, false
	parsed := map[string]*NVDSeverity{}
	for s.Scan() {
		line := s.Bytes()
		var v nvdOverlayLine
		if err := json.Unmarshal(line, &v); err != nil {
			return nil, errCorruptNVDOverlay
		}
		if ended {
			return nil, errCorruptNVDOverlay
		}
		if first {
			if v.Schema != nvdOverlaySchema || v.Source != "nvd-overlay" {
				return nil, errCorruptNVDOverlay
			}
			first = false
		} else if v.Checksum != "" {
			if v.Count != count || v.Checksum != hex.EncodeToString(h.Sum(nil)) {
				return nil, errCorruptNVDOverlay
			}
			ended = true
			continue
		} else {
			if v.ID == "" {
				return nil, errCorruptNVDOverlay
			}
			if v.Rejected {
				parsed[v.ID] = nil
			} else if v.Score != nil {
				score := *v.Score
				parsed[v.ID] = &score
			} else {
				return nil, errCorruptNVDOverlay
			}
			count++
		}
		h.Write(line)
		h.Write([]byte{'\n'})
	}
	if s.Err() != nil || !ended {
		return nil, errCorruptNVDOverlay
	}
	return parsed, nil
}

func (c *Client) writeNVDOverlay(overlay map[string]*NVDSeverity) error {
	ids := make([]string, 0, len(overlay))
	for id := range overlay {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return c.cache.WriteDerived("nvd", nvdOverlayName, func(w io.Writer) error {
		h := sha256.New()
		out := io.MultiWriter(w, h)
		enc := json.NewEncoder(out)
		if err := enc.Encode(nvdOverlayLine{Schema: nvdOverlaySchema, Source: "nvd-overlay"}); err != nil {
			return err
		}
		count := 0
		for _, id := range ids {
			line := nvdOverlayLine{ID: id}
			if s := overlay[id]; s != nil {
				line.Score = s
			} else {
				line.Rejected = true
			}
			if err := enc.Encode(line); err != nil {
				return err
			}
			count++
		}
		return json.NewEncoder(w).Encode(nvdOverlayLine{Count: count, Checksum: hex.EncodeToString(h.Sum(nil))})
	})
}

func (c *Client) clearNVDOverlay() error {
	return c.cache.RemoveDerived("nvd", nvdOverlayName)
}

// --- small string/byte helpers ----------------------------------------------

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
