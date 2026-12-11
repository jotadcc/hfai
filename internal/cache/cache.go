// Package cache is HFAI's offline feed cache: XDG-located per-source storage
// with sidecar freshness metadata, conditional GET refresh, corruption
// recovery with a last-known-good fallback, and staleness classification.
//
// It mirrors docs/architecture.md §Offline cache. The HTTP client, clock,
// cache root, timeouts and backoff are all injectable so tests run fast and
// never touch the network.
package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Freshness windows from docs/architecture.md §Offline cache: fresh under
// 48h, stale up to 14 days, beyond that the source is unavailable for the
// run.
const (
	FreshWindow = 48 * time.Hour
	StaleWindow = 14 * 24 * time.Hour
)

// Clock returns the current time; injectable so staleness is testable.
type Clock func() time.Time

// Config configures a Cache. Zero values fall back to safe defaults.
type Config struct {
	// Root is the cache root directory. If empty it is resolved from
	// $XDG_CACHE_HOME/hfai, falling back to ~/.cache/hfai.
	Root string
	// Clock defaults to time.Now.
	Clock Clock
	// HTTPClient is used for all requests. If nil a client with RequestTimeout
	// is created.
	HTTPClient *http.Client
	// RequestTimeout bounds a single HTTP request. Defaults to 90s per
	// docs/architecture.md (CVE Tracker requests were observed at 20–60s).
	RequestTimeout time.Duration
	// MaxRetries is the number of additional attempts after the first.
	// Defaults to 3.
	MaxRetries int
	// Backoff returns the delay before retry attempt n (n starts at 1).
	// Defaults to a short linear backoff. Injectable so tests don't sleep.
	Backoff func(attempt int) time.Duration
	// SourceBudget bounds the total wall-clock time spent fetching one source
	// across all retries. Zero means no budget.
	SourceBudget time.Duration
	// Sleep is used to wait between retries; injectable for tests. Defaults to
	// time.Sleep.
	Sleep func(time.Duration)
}

// Cache fetches and caches feed blobs.
type Cache struct {
	cfg Config
}

// Request describes one cacheable fetch.
type Request struct {
	// Source is the per-source subdirectory name, e.g. "osv", "oval".
	Source string
	// Name is the blob file name within the source directory, e.g.
	// "osv-all.tar.xz". Defaults to "blob".
	Name string
	// URL is the source URL.
	URL string
	// SchemaVersion lets a future HFAI detect an incompatible cache and
	// re-fetch rather than mis-parse it. A stored blob whose SchemaVersion
	// differs is treated as corrupt.
	SchemaVersion int
	// Header carries extra request headers (e.g. an NVD API key).
	Header map[string]string
	// Validate optionally parses the blob to confirm it is usable. A blob that
	// fails Validate is treated as corrupt (deleted and re-fetched). It may be
	// nil when a checksum match is sufficient.
	Validate func([]byte) error
	// ValidateFile is the file-backed counterpart of Validate, used only by
	// FetchFile: it validates the blob by its on-disk path so a large feed (the
	// Debian OSV zip, the tracker JSON) is parsed straight from the file through
	// an io.ReaderAt / streaming decoder and never loaded whole into memory
	// (design §4 memory budget). A blob that fails it is treated as corrupt.
	ValidateFile func(path string) error
	// Timeout overrides Config.RequestTimeout for this request when non-zero. It
	// lets a large download (an NVD yearly feed, which can be tens of MB) use a
	// generous per-request timeout without raising the default for every other
	// feed. Retries and backoff are unchanged.
	Timeout time.Duration
}

// Result is the outcome of a Fetch.
type Result struct {
	Data        []byte
	ContentHash string // Source version of a validated versioned blob.
	Freshness   Freshness
	NotModified bool // server returned 304 and the cached blob was kept
	UsedLKG     bool // fell back to the last-known-good blob
}

// Freshness classifies the age of the returned data.
type Freshness struct {
	Source    string
	FetchedAt time.Time
	Age       time.Duration
	// Stale is true for data in the (48h, 14d] window or any last-known-good
	// fallback.
	Stale bool
	// Available is false when no usable data could be produced, or when the
	// data is older than the 14-day staleness window and must be treated as a
	// source outage for this run.
	Available bool
}

// FeedFreshness flattens a Freshness into the shared reporting shape used in
// docs/architecture.md §Shared types (correlate.FeedFreshness mirrors this).
type FeedFreshness struct {
	Source    string
	FetchedAt string // RFC3339
	Stale     bool
}

// ToFeedFreshness renders the Freshness for surfacing to the user.
func (f Freshness) ToFeedFreshness() FeedFreshness {
	ts := ""
	if !f.FetchedAt.IsZero() {
		ts = f.FetchedAt.UTC().Format(time.RFC3339)
	}
	return FeedFreshness{Source: f.Source, FetchedAt: ts, Stale: f.Stale}
}

type meta struct {
	Source        string    `json:"source"`
	URL           string    `json:"url"`
	FetchedAt     time.Time `json:"fetched_at"`
	ETag          string    `json:"etag,omitempty"`
	LastModified  string    `json:"last_modified,omitempty"`
	SchemaVersion int       `json:"schema_version"`
	ContentHash   string    `json:"content_hash,omitempty"`
	Checksum      string    `json:"checksum"` // sha256 hex of the blob
}

// New builds a Cache, resolving the cache root and creating it if needed.
func New(cfg Config) (*Cache, error) {
	if cfg.Root == "" {
		root, err := defaultRoot()
		if err != nil {
			return nil, err
		}
		cfg.Root = root
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = 90 * time.Second
	}
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 3
	}
	if cfg.Backoff == nil {
		cfg.Backoff = func(attempt int) time.Duration { return time.Duration(attempt) * 500 * time.Millisecond }
	}
	if cfg.Sleep == nil {
		cfg.Sleep = time.Sleep
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: cfg.RequestTimeout}
	}
	client := *cfg.HTTPClient
	checkRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if checkRedirect != nil {
			if err := checkRedirect(req, via); err != nil {
				return err
			}
		} else if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
			req.Header.Del("apiKey")
		}
		return nil
	}
	cfg.HTTPClient = &client
	if err := os.MkdirAll(cfg.Root, 0o755); err != nil {
		return nil, fmt.Errorf("cache: create root %q: %w", cfg.Root, err)
	}
	return &Cache{cfg: cfg}, nil
}

// defaultRoot resolves $XDG_CACHE_HOME/hfai, falling back to ~/.cache/hfai.
func defaultRoot() (string, error) {
	if xdg := os.Getenv("XDG_CACHE_HOME"); xdg != "" {
		return filepath.Join(xdg, "hfai"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cache: resolve home directory: %w", err)
	}
	return filepath.Join(home, ".cache", "hfai"), nil
}

func (c *Cache) blobPath(r Request) string { return filepath.Join(c.cfg.Root, r.Source, r.name()) }
func (c *Cache) metaPath(r Request) string { return c.blobPath(r) + ".meta.json" }
func (c *Cache) lkgBlobPath(r Request) string {
	return filepath.Join(c.cfg.Root, r.Source, r.name()+".lkg")
}
func (c *Cache) lkgMetaPath(r Request) string { return c.lkgBlobPath(r) + ".meta.json" }

func (r Request) name() string {
	if r.Name != "" {
		return r.Name
	}
	return "blob"
}

var errCorrupt = errors.New("cached blob failed validation")

// StatusError reports a non-success HTTP status returned by a feed endpoint.
// It is returned (wrapped) by Fetch so callers can classify an outage by its
// HTTP status — e.g. the CVE Tracker cross-check turning a 422/500 into a
// visible, fail-soft coverage gap — without string-matching the message.
type StatusError struct {
	Source string
	Status int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("cache: %q returned HTTP %d", e.Source, e.Status)
}

// ValidationError reports that a fetched 200 response did not parse as the
// expected feed document (the Request.Validate hook failed). It is returned
// (wrapped) by Fetch so callers can tell an invalid/unparsable response apart
// from a transport failure or an HTTP-status outage.
type ValidationError struct {
	Source string
	Err    error
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("cache: fetched blob for %q failed validation: %v", e.Source, e.Err)
}

func (e *ValidationError) Unwrap() error { return e.Err }

// Fetch returns the blob for r, refreshing it over the network when possible
// and otherwise serving cached data per the corruption/staleness rules in
// docs/architecture.md §Offline cache.
func (c *Cache) Fetch(ctx context.Context, r Request) (Result, error) {
	if err := os.MkdirAll(filepath.Join(c.cfg.Root, r.Source), 0o755); err != nil {
		return Result{}, fmt.Errorf("cache: create source dir for %q: %w", r.Source, err)
	}

	// Load the existing blob with the cheap integrity checks only (meta, schema,
	// checksum). Its Validate — a full parse — is deferred until the existing
	// data is actually about to be served (the 304 and cache-fallback paths
	// below), so a refresh that replaces the blob never parses the old archive.
	// On a successful refresh or a valid 304 the feed is parsed once. Otherwise
	// each candidate (new download, cached blob, last-known-good blob) is
	// validated in turn, one at a time, until one passes (docs/architecture.md
	// §Offline cache).
	existing, existingData, existErr := c.loadChecked(r, c.blobPath(r), c.metaPath(r))
	if existErr != nil && !errors.Is(existErr, os.ErrNotExist) {
		// A corrupt cached blob is deleted and re-fetched (no conditional
		// headers, since the bytes are gone).
		_ = os.Remove(c.blobPath(r))
		_ = os.Remove(c.metaPath(r))
		existing, existingData = nil, nil
	}

	resp, body, status, err := c.doRequest(ctx, r, existing)
	switch {
	case err == nil && status == http.StatusNotModified && existing != nil:
		// 304: the cached blob is what we serve, so validate it (a full parse)
		// before returning. A blob that passes its checksum but fails to parse
		// is corrupt all the same; rather than serve unvalidated data we remove
		// it and fall through to the last-known-good / unavailable path (fail
		// closed, docs/architecture.md §Offline cache). We do not re-fetch
		// unconditionally here: the body is unchanged per the server, so a fresh
		// GET would return the same bytes; the LKG fallback is the bounded,
		// non-looping recovery.
		if verr := validate(r, existingData); verr != nil {
			_ = os.Remove(c.blobPath(r))
			_ = os.Remove(c.metaPath(r))
			existing, existingData = nil, nil
			err = &ValidationError{Source: r.Source, Err: verr}
			break
		}
		// Keep the blob, only bump the fetch timestamp.
		existing.FetchedAt = c.now()
		if werr := writeMeta(c.metaPath(r), existing); werr != nil {
			return Result{}, werr
		}
		return Result{Data: existingData, NotModified: true, Freshness: c.freshness(r.Source, existing.FetchedAt)}, nil

	case err == nil && status == http.StatusOK:
		if verr := validate(r, body); verr != nil {
			// Fetched a usable-looking response that does not parse; do not
			// overwrite good cache — fall through to the cache/LKG fallback.
			err = &ValidationError{Source: r.Source, Err: verr}
			break
		}
		// Promote the previous good blob to last-known-good before overwriting.
		// It passed the cheap checks above, so its bytes are identical to data
		// that validated when it was first stored — no re-parse is needed.
		if existing != nil && existingData != nil {
			_ = c.promoteLKG(r, existingData, existing)
		}
		m := &meta{
			Source:        r.Source,
			URL:           r.URL,
			FetchedAt:     c.now(),
			ETag:          resp.Header.Get("ETag"),
			LastModified:  resp.Header.Get("Last-Modified"),
			SchemaVersion: r.SchemaVersion,
			Checksum:      checksum(body),
		}
		if werr := c.store(r, body, m); werr != nil {
			return Result{}, werr
		}
		return Result{Data: body, Freshness: c.freshness(r.Source, m.FetchedAt)}, nil
	}

	// Network failed, returned an unusable status, the fetched body did not
	// validate, or the 304 blob was corrupt. Serve whatever cache we still
	// trust — validating it (a full parse) before returning, since this is the
	// data we hand back. A blob that fails here is corrupt: remove it and fall
	// through to the last-known-good copy (fail closed).
	if existing != nil && existingData != nil {
		if verr := validate(r, existingData); verr == nil {
			fr := c.freshness(r.Source, existing.FetchedAt)
			return Result{Data: existingData, Freshness: fr}, wrapFetchErr(err)
		}
		_ = os.Remove(c.blobPath(r))
		_ = os.Remove(c.metaPath(r))
	}

	// Fall back to the last-known-good blob, flagged stale.
	if lkgMeta, lkgData, lerr := c.loadValid(r, c.lkgBlobPath(r), c.lkgMetaPath(r)); lerr == nil {
		fr := c.freshness(r.Source, lkgMeta.FetchedAt)
		fr.Stale = true

		return Result{Data: lkgData, UsedLKG: true, Freshness: fr}, wrapFetchErr(err)
	}

	return Result{Freshness: Freshness{Source: r.Source, Available: false}}, fmt.Errorf("cache: %q unavailable and no usable cache: %w", r.Source, wrapFetchErr(err))
}

// FetchFile is Fetch's file-backed counterpart: it returns the on-disk path of
// the validated blob instead of its bytes, and — unlike Fetch — never holds the
// whole blob in memory. The download is streamed to a temp file in the cache
// dir while its checksum is computed on the fly, the cached blob's checksum is
// read by streaming the file, and validation runs through Request.ValidateFile
// on the file path (the Debian OSV zip through zip.NewReader on an io.ReaderAt,
// the tracker JSON through a streaming json.Decoder). No os.ReadFile/io.ReadAll
// of the whole blob happens on any path (design §4 memory budget).
//
// It otherwise mirrors Fetch's control flow exactly: conditional GET, the 304
// fast path, parse-on-serve validation, the last-known-good fallback, and the
// staleness window all behave identically. Ubuntu's Fetch is untouched. The
// returned path is valid until the next refresh of the same request.
func (c *Cache) FetchFile(ctx context.Context, r Request) (string, Freshness, error) {
	if err := os.MkdirAll(filepath.Join(c.cfg.Root, r.Source), 0o755); err != nil {
		return "", Freshness{Source: r.Source}, fmt.Errorf("cache: create source dir for %q: %w", r.Source, err)
	}
	blobPath, metaPath := c.blobPath(r), c.metaPath(r)

	// Cheap integrity checks only (meta, schema, streamed checksum); the full
	// ValidateFile parse is deferred until the data is about to be served, so a
	// refresh that replaces the blob never parses the old archive.
	existing, existErr := c.loadCheckedFile(r, blobPath, metaPath)
	if existErr != nil && !errors.Is(existErr, os.ErrNotExist) {
		_ = os.Remove(blobPath)
		_ = os.Remove(metaPath)
		existing = nil
	}

	resp, tmpPath, sum, status, err := c.doRequestFile(ctx, r, existing)
	switch {
	case err == nil && status == http.StatusNotModified && existing != nil:
		// 304: we serve the cached blob, so validate it (a full parse) first.
		if verr := validateFile(r, blobPath); verr != nil {
			_ = os.Remove(blobPath)
			_ = os.Remove(metaPath)
			existing = nil
			err = &ValidationError{Source: r.Source, Err: verr}
			break
		}
		existing.FetchedAt = c.now()
		if werr := writeMeta(metaPath, existing); werr != nil {
			return "", Freshness{Source: r.Source}, werr
		}
		return blobPath, c.freshness(r.Source, existing.FetchedAt), nil

	case err == nil && status == http.StatusOK:
		if verr := validateFile(r, tmpPath); verr != nil {
			// A usable-looking download that does not parse: drop it and keep the
			// good cache (fall through to the cache/LKG fallback).
			_ = os.Remove(tmpPath)
			err = &ValidationError{Source: r.Source, Err: verr}
			break
		}
		// Promote the previous good blob to last-known-good before overwriting.
		if existing != nil {
			_ = c.promoteLKGFile(r, existing)
		}
		m := &meta{
			Source:        r.Source,
			URL:           r.URL,
			FetchedAt:     c.now(),
			ETag:          resp.Header.Get("ETag"),
			LastModified:  resp.Header.Get("Last-Modified"),
			SchemaVersion: r.SchemaVersion,
			Checksum:      sum,
		}
		if werr := os.Rename(tmpPath, blobPath); werr != nil {
			_ = os.Remove(tmpPath)
			return "", Freshness{Source: r.Source}, fmt.Errorf("cache: install blob for %q: %w", r.Source, werr)
		}
		if werr := writeMeta(metaPath, m); werr != nil {
			return "", Freshness{Source: r.Source}, werr
		}
		return blobPath, c.freshness(r.Source, m.FetchedAt), nil
	}

	// Network failed, an unusable status, the download did not validate, or the
	// 304 blob was corrupt. Serve whatever cache we still trust, validating it
	// first; a blob that fails here is corrupt (fail closed).
	if existing != nil {
		if verr := validateFile(r, blobPath); verr == nil {
			return blobPath, c.freshness(r.Source, existing.FetchedAt), wrapFetchErr(err)
		}
		_ = os.Remove(blobPath)
		_ = os.Remove(metaPath)
	}

	// Fall back to the last-known-good blob, flagged stale.
	if lkgMeta, lerr := c.loadValidFile(r, c.lkgBlobPath(r), c.lkgMetaPath(r)); lerr == nil {
		fr := c.freshness(r.Source, lkgMeta.FetchedAt)
		fr.Stale = true
		return c.lkgBlobPath(r), fr, wrapFetchErr(err)
	}

	return "", Freshness{Source: r.Source, Available: false}, fmt.Errorf("cache: %q unavailable and no usable cache: %w", r.Source, wrapFetchErr(err))
}

// loadCheckedFile is loadChecked for FetchFile: it runs the same cheap integrity
// checks (meta readability, source/URL identity, schema version, checksum) but
// reads the blob's checksum by streaming the file rather than loading it, so the
// large Debian blobs are never held in memory. It returns os.ErrNotExist when
// the blob or meta is absent and errCorrupt when a check fails.
func (c *Cache) loadCheckedFile(r Request, blobPath, metaPath string) (*meta, error) {
	m, err := readMeta(metaPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("%w: meta unreadable: %v", errCorrupt, err)
	}
	if m.Source != r.Source || m.URL != r.URL {
		return nil, fmt.Errorf("%w: source or URL mismatch", errCorrupt)
	}
	if m.SchemaVersion != r.SchemaVersion {
		return nil, fmt.Errorf("%w: schema version %d != %d", errCorrupt, m.SchemaVersion, r.SchemaVersion)
	}
	sum, err := fileChecksum(blobPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("%w: blob unreadable: %v", errCorrupt, err)
	}
	if sum != m.Checksum {
		return nil, fmt.Errorf("%w: checksum mismatch", errCorrupt)
	}
	return m, nil
}

// loadValidFile is loadCheckedFile followed by Request.ValidateFile (a full
// parse from the file), used for the last-known-good blob at the moment it is
// about to be served.
func (c *Cache) loadValidFile(r Request, blobPath, metaPath string) (*meta, error) {
	m, err := c.loadCheckedFile(r, blobPath, metaPath)
	if err != nil {
		return nil, err
	}
	if err := validateFile(r, blobPath); err != nil {
		return nil, fmt.Errorf("%w: %v", errCorrupt, err)
	}
	return m, nil
}

func validateFile(r Request, path string) error {
	if r.ValidateFile == nil {
		return nil
	}
	return r.ValidateFile(path)
}

// fileChecksum streams a file through sha256 so a large blob's checksum is
// computed without holding the file in memory.
func fileChecksum(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// promoteLKGFile moves the current blob to the last-known-good slot (a cheap
// rename rather than a re-read) and copies its meta, before a fresh download
// overwrites it.
func (c *Cache) promoteLKGFile(r Request, m *meta) error {
	if err := os.Rename(c.blobPath(r), c.lkgBlobPath(r)); err != nil {
		return err
	}
	return writeMeta(c.lkgMetaPath(r), m)
}

// doRequestFile mirrors doRequest but, on a 200, streams the body to a temp file
// in the source dir while computing its checksum, returning the temp path and
// checksum instead of a body slice. Caller owns the temp file (rename it into
// place or remove it). A 304 or other status returns no temp file.
func (c *Cache) doRequestFile(ctx context.Context, r Request, existing *meta) (*http.Response, string, string, int, error) {
	if r.URL == "" {
		return nil, "", "", 0, errors.New("cache: request URL is empty")
	}

	reqCtx := ctx
	var cancel context.CancelFunc
	if c.cfg.SourceBudget > 0 {
		reqCtx, cancel = context.WithTimeout(ctx, c.cfg.SourceBudget)
		defer cancel()
	}

	var lastErr error
	attempts := c.cfg.MaxRetries + 1
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			select {
			case <-reqCtx.Done():
				return nil, "", "", 0, fmt.Errorf("cache: source budget exceeded for %q: %w", r.Source, reqCtx.Err())
			default:
			}
			c.cfg.Sleep(c.cfg.Backoff(attempt))
		}

		resp, tmpPath, sum, status, err := c.attemptFile(reqCtx, r, existing)
		if err != nil {
			lastErr = err
			continue
		}
		switch {
		case status == http.StatusNotModified, status == http.StatusOK:
			return resp, tmpPath, sum, status, nil
		case status >= 500 || status == http.StatusTooManyRequests:
			lastErr = &StatusError{Source: r.Source, Status: status}
			continue // retryable
		default:
			return resp, tmpPath, sum, status, &StatusError{Source: r.Source, Status: status}
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("cache: %q exhausted %d attempts", r.Source, attempts)
	}
	return nil, "", "", 0, lastErr
}

func (c *Cache) attemptFile(ctx context.Context, r Request, existing *meta) (*http.Response, string, string, int, error) {
	reqCtx, cancel := context.WithTimeout(ctx, c.requestTimeout(r))
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, r.URL, nil)
	if err != nil {
		return nil, "", "", 0, fmt.Errorf("cache: build request for %q: %w", r.Source, err)
	}
	for k, v := range r.Header {
		req.Header.Set(k, v)
	}
	if existing != nil {
		if existing.ETag != "" {
			req.Header.Set("If-None-Match", existing.ETag)
		}
		if existing.LastModified != "" {
			req.Header.Set("If-Modified-Since", existing.LastModified)
		}
	}

	resp, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, "", "", 0, fmt.Errorf("cache: request %q: %w", r.Source, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified || resp.StatusCode != http.StatusOK {
		return resp, "", "", resp.StatusCode, nil
	}

	// Stream the 200 body straight to a temp file, checksumming as it goes, so
	// the blob is never held in memory.
	tmp, err := os.CreateTemp(filepath.Join(c.cfg.Root, r.Source), ".tmp-dl-*")
	if err != nil {
		return nil, "", "", 0, fmt.Errorf("cache: create temp for %q: %w", r.Source, err)
	}
	h := sha256.New()
	if _, err := io.Copy(tmp, io.TeeReader(resp.Body, h)); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return nil, "", "", 0, fmt.Errorf("cache: stream body for %q: %w", r.Source, err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return nil, "", "", 0, fmt.Errorf("cache: finalize temp for %q: %w", r.Source, err)
	}
	return resp, tmp.Name(), hex.EncodeToString(h.Sum(nil)), resp.StatusCode, nil
}

func wrapFetchErr(err error) error {
	if err == nil {
		return errors.New("fetch failed")
	}
	return err
}

func (c *Cache) now() time.Time { return c.cfg.Clock() }

// requestTimeout returns the per-request timeout for r: its own Timeout when
// set, otherwise the cache default.
func (c *Cache) requestTimeout(r Request) time.Duration {
	if r.Timeout > 0 {
		return r.Timeout
	}
	return c.cfg.RequestTimeout
}

// Root returns the resolved cache root directory. It is exported so a cache
// maintenance command (hfai clean) can locate the per-source subdirectories.
func (c *Cache) Root() string { return c.cfg.Root }

// DefaultRoot resolves the cache root HFAI would use ($XDG_CACHE_HOME/hfai,
// falling back to ~/.cache/hfai) without creating it. A maintenance command
// that must resolve the same root as a Cache (e.g. hfai clean) uses this.
func DefaultRoot() (string, error) { return defaultRoot() }

// Get performs a plain GET of url using the cache's HTTP client, retries,
// backoff and per-request timeout (overridable via timeout; zero uses the
// default), returning the response body and HTTP status. It reads and writes
// no cached file. The HTTP status is reported even for a non-2xx outcome so a
// caller can distinguish a 404 (e.g. probing for a not-yet-published NVD year)
// from a transport failure. source only labels error messages.
func (c *Cache) Get(ctx context.Context, source, url string, timeout time.Duration) ([]byte, int, error) {
	_, body, status, err := c.doRequest(ctx, Request{Source: source, URL: url, Timeout: timeout}, nil)
	if err != nil {
		var se *StatusError
		if status == 0 && errors.As(err, &se) {
			status = se.Status
		}
		return body, status, err
	}
	return body, status, nil
}

// GetOnce performs one uncached request without the cache retry policy. Callers
// that need source-specific rate limiting can control retries themselves.
func (c *Cache) GetOnce(ctx context.Context, source, url string, timeout time.Duration) ([]byte, int, error) {
	return c.GetOnceWithHeaders(ctx, source, url, timeout, nil)
}

// GetOnceWithHeaders is GetOnce with additional request headers.
func (c *Cache) GetOnceWithHeaders(ctx context.Context, source, url string, timeout time.Duration, header map[string]string) ([]byte, int, error) {
	_, body, status, err := c.attempt(ctx, Request{Source: source, URL: url, Timeout: timeout, Header: header}, nil)
	return body, status, err
}

// LoadCached returns the cached blob bytes and ContentHash for r using only the
// cheap integrity checks (meta readability, source/URL identity, schema version
// and checksum), with no network access. It falls back to the last-known-good
// blob when the primary is absent or fails a cheap check. It returns
// os.ErrNotExist when no usable cached blob is present. The full Validate parse
// is left to the caller, which rebuilds any derived view from these bytes.
func (c *Cache) LoadCached(r Request) ([]byte, string, error) {
	if m, data, err := c.loadChecked(r, c.blobPath(r), c.metaPath(r)); err == nil {
		return data, m.ContentHash, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		// Primary present but corrupt: fall through to the last-known-good copy.
	}
	if m, data, err := c.loadChecked(r, c.lkgBlobPath(r), c.lkgMetaPath(r)); err == nil {
		return data, m.ContentHash, nil
	}
	return nil, "", os.ErrNotExist
}

// CachedContentHash returns the stored ContentHash for r's blob, read from the
// meta sidecar alone (no blob read, no network). ok is false when there is no
// matching meta. It lets a caller decide whether a versioned feed needs a fresh
// download without loading a potentially large blob just to read its version.
func (c *Cache) CachedContentHash(r Request) (string, bool) {
	m, err := readMeta(c.metaPath(r))
	if err != nil || m.Source != r.Source || m.URL != r.URL || m.SchemaVersion != r.SchemaVersion {
		return "", false
	}
	return m.ContentHash, true
}

// HasPrimary reports whether r has a checksum-validated primary blob. It does
// not fall back to the last-known-good copy, so a caller can tell a current
// blob from an older fallback.
func (c *Cache) HasPrimary(r Request) bool {
	_, _, err := c.loadChecked(r, c.blobPath(r), c.metaPath(r))
	return err == nil
}

// freshness classifies data fetched at fetchedAt relative to now.
func (c *Cache) freshness(source string, fetchedAt time.Time) Freshness {
	age := c.now().Sub(fetchedAt)
	fr := Freshness{Source: source, FetchedAt: fetchedAt, Age: age, Available: true}
	switch {
	case age < FreshWindow:
		fr.Stale = false
	case age <= StaleWindow:
		fr.Stale = true
	default:
		fr.Stale = true
		fr.Available = false // beyond 14 days: treat as an outage for this run
	}
	return fr
}

// loadChecked reads a blob+meta pair and verifies the cheap integrity checks:
// meta readability, source/URL identity, schema version and checksum. It does
// NOT run Request.Validate (a full parse) — callers defer that until the data
// is actually about to be served, so a refresh that replaces the blob never
// parses the old archive (see Fetch). It returns os.ErrNotExist if the blob is
// absent and errCorrupt if it exists but fails a cheap check.
func (c *Cache) loadChecked(r Request, blobPath, metaPath string) (*meta, []byte, error) {
	data, err := os.ReadFile(blobPath)
	if err != nil {
		return nil, nil, err
	}
	m, err := readMeta(metaPath)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: meta unreadable: %v", errCorrupt, err)
	}
	if m.Source != r.Source || m.URL != r.URL {
		return nil, nil, fmt.Errorf("%w: source or URL mismatch", errCorrupt)
	}
	if m.SchemaVersion != r.SchemaVersion {
		return nil, nil, fmt.Errorf("%w: schema version %d != %d", errCorrupt, m.SchemaVersion, r.SchemaVersion)
	}
	if checksum(data) != m.Checksum {
		return nil, nil, fmt.Errorf("%w: checksum mismatch", errCorrupt)
	}
	return m, data, nil
}

// loadValid is loadChecked followed by Request.Validate (a full parse). It is
// used for the last-known-good blob, which is validated at the moment it is
// about to be served. It returns os.ErrNotExist if the blob is absent and
// errCorrupt if it exists but fails any check.
func (c *Cache) loadValid(r Request, blobPath, metaPath string) (*meta, []byte, error) {
	m, data, err := c.loadChecked(r, blobPath, metaPath)
	if err != nil {
		return nil, nil, err
	}
	if err := validate(r, data); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", errCorrupt, err)
	}
	return m, data, nil
}

func validate(r Request, data []byte) error {
	if r.Validate == nil {
		return nil
	}
	return r.Validate(data)
}

// doRequest performs the HTTP request with conditional headers, retries and a
// per-source time budget. It returns the response, body (for 200), and status
// code. A 304 or 200 is returned without error; other outcomes return an
// error after retries are exhausted.
func (c *Cache) doRequest(ctx context.Context, r Request, existing *meta) (*http.Response, []byte, int, error) {
	if r.URL == "" {
		return nil, nil, 0, errors.New("cache: request URL is empty")
	}

	reqCtx := ctx
	var cancel context.CancelFunc
	if c.cfg.SourceBudget > 0 {
		reqCtx, cancel = context.WithTimeout(ctx, c.cfg.SourceBudget)
		defer cancel()
	}

	var lastErr error
	attempts := c.cfg.MaxRetries + 1
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			select {
			case <-reqCtx.Done():
				return nil, nil, 0, fmt.Errorf("cache: source budget exceeded for %q: %w", r.Source, reqCtx.Err())
			default:
			}
			c.cfg.Sleep(c.cfg.Backoff(attempt))
		}

		resp, body, status, err := c.attempt(reqCtx, r, existing)
		if err != nil {
			lastErr = err
			continue
		}
		switch {
		case status == http.StatusNotModified, status == http.StatusOK:
			return resp, body, status, nil
		case status >= 500 || status == http.StatusTooManyRequests:
			lastErr = &StatusError{Source: r.Source, Status: status}
			continue // retryable
		default:
			return resp, body, status, &StatusError{Source: r.Source, Status: status}
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("cache: %q exhausted %d attempts", r.Source, attempts)
	}
	return nil, nil, 0, lastErr
}

func (c *Cache) attempt(ctx context.Context, r Request, existing *meta) (*http.Response, []byte, int, error) {
	reqCtx, cancel := context.WithTimeout(ctx, c.requestTimeout(r))
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, r.URL, nil)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("cache: build request for %q: %w", r.Source, err)
	}
	for k, v := range r.Header {
		req.Header.Set(k, v)
	}
	if existing != nil {
		if existing.ETag != "" {
			req.Header.Set("If-None-Match", existing.ETag)
		}
		if existing.LastModified != "" {
			req.Header.Set("If-Modified-Since", existing.LastModified)
		}
	}

	resp, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("cache: request %q: %w", r.Source, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return resp, nil, resp.StatusCode, nil
	}
	if resp.StatusCode != http.StatusOK {
		return resp, nil, resp.StatusCode, nil
	}
	reader := io.Reader(resp.Body)
	if hook, ok := ctx.Value(progressKey{}).(func(int64, int64)); ok {
		hook(0, resp.ContentLength)
		reader = &progressReader{reader: reader, total: resp.ContentLength, hook: hook}
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("cache: read body for %q: %w", r.Source, err)
	}
	return resp, body, resp.StatusCode, nil
}

type progressKey struct{}
type progressReader struct {
	reader      io.Reader
	done, total int64
	hook        func(int64, int64)
}

func (r *progressReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n > 0 {
		r.done += int64(n)
		r.hook(r.done, r.total)
	}
	return n, err
}

// WithProgress reports bytes read for each successful HTTP response, resetting on retries.
func WithProgress(ctx context.Context, hook func(int64, int64)) context.Context {
	return context.WithValue(ctx, progressKey{}, hook)
}

func (c *Cache) store(r Request, data []byte, m *meta) error {
	if err := writeFileAtomic(c.blobPath(r), data); err != nil {
		return fmt.Errorf("cache: write blob for %q: %w", r.Source, err)
	}
	if err := writeMeta(c.metaPath(r), m); err != nil {
		return fmt.Errorf("cache: write meta for %q: %w", r.Source, err)
	}
	return nil
}

func (c *Cache) promoteLKG(r Request, data []byte, m *meta) error {
	if err := writeFileAtomic(c.lkgBlobPath(r), data); err != nil {
		return err
	}
	return writeMeta(c.lkgMetaPath(r), m)
}

func checksum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func readMeta(path string) (*meta, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m meta
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func writeMeta(path string, m *meta) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw)
}

// writeFileAtomic writes via a temp file and rename so a crash mid-write can
// never leave a half-written blob that would later fail its checksum.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}
