// Package feeds fetches and parses Canonical's security feeds and the
// enrichment sources HFAI uses, converting each into the normalized
// correlate.Advisory / FeedSet shapes the correlation engine consumes.
//
// OSV (bulk tarball) and OVAL (bulk bzip2) are the primary sources that
// establish exposure. The CVE Tracker JSON API is a fail-soft cross-check
// only (see cvetracker.go for Canonical's "not for production automation"
// guidance). Launchpad is remediation evidence, never exposure. CISA KEV and
// NVD are enrichment keyed on CVE ID.
//
// Every base URL is injectable so tests drive httptest servers; no code here
// contacts a live endpoint during tests.
package feeds

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
)

// Default endpoint URLs, all verified live on 2026-11-19 (see
// docs/data-sources.md). Base URLs are overridable on the Client for tests.
const (
	DefaultOSVURL       = "https://security-metadata.canonical.com/osv/osv-all.tar.xz"
	DefaultOVALBaseURL  = "https://security-metadata.canonical.com/oval"
	DefaultTrackerURL   = "https://ubuntu.com"
	DefaultLaunchpadURL = "https://api.launchpad.net"
	DefaultKEVURL       = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultNVDBaseURL   = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	// DefaultDebianTrackerURL is the Debian security-tracker JSON (status of
	// record) and DefaultDebianOSVURL (debian_osv.go) the Debian OSV archive.
	DefaultDebianTrackerURL = "https://security-tracker.debian.org/tracker/data/json"
	// defaultTrackerLimit is the CVE Tracker cves.json page size. The endpoint
	// rejects limit > 20 with HTTP 422 ("Must be greater than or equal to 1 and
	// less than or equal to 20"), so 20 is the API maximum; listPackageCVEs
	// paginates with ?offset= until a short page. A larger value here previously
	// made every cross-check 422 and silently fall back to a plain scan.
	defaultTrackerLimit = 20
)

// Cache schema versions let a future HFAI detect an incompatible cached blob
// and re-fetch rather than mis-parse it.
const (
	schemaOSV        = 1
	schemaOVAL       = 1
	schemaCVETracker = 1
	schemaLaunchpad  = 1
	schemaKEV        = 1
	schemaNVD        = 1
	// Debian primary feeds (design §4).
	schemaDebianTracker = 1
	schemaDebianOSV     = 1
)

// Client fetches feeds through the offline cache.
type Client struct {
	cache *cache.Cache

	OSVURL           string
	OVALBaseURL      string
	TrackerBaseURL   string
	LaunchpadBaseURL string
	KEVURL           string
	NVDBaseURL       string
	DebianTrackerURL string
	DebianOSVURL     string
	NVDFeedURL       string

	// NVDUpdateTimeout bounds a single yearly/modified/recent NVD download
	// during hfai update. A current-year feed can be tens of MB, which is tight
	// for the 90s default; this raises it only for those bodies, never for the
	// small descriptors or other feeds. Injectable for tests.
	NVDUpdateTimeout time.Duration

	// NVDGapSleep controls spacing between API requests; nil uses a context-aware timer.
	NVDGapSleep func(context.Context, time.Duration) error

	// NVDAPIKey is sent as the apiKey header when non-empty. Read from the
	// NVD_API_KEY environment variable by NewClient; never committed.
	NVDAPIKey string
}

// NewClient builds a Client with the default endpoints, backed by c.
func NewClient(c *cache.Cache) *Client {
	return &Client{
		cache:            c,
		OSVURL:           DefaultOSVURL,
		OVALBaseURL:      DefaultOVALBaseURL,
		TrackerBaseURL:   DefaultTrackerURL,
		LaunchpadBaseURL: DefaultLaunchpadURL,
		KEVURL:           DefaultKEVURL,
		NVDBaseURL:       DefaultNVDBaseURL,
		DebianTrackerURL: DefaultDebianTrackerURL,
		DebianOSVURL:     DefaultDebianOSVURL,
		NVDFeedURL:       DefaultNVDFeedURL,
		NVDUpdateTimeout: DefaultNVDUpdateTimeout,
		NVDAPIKey:        os.Getenv("NVD_API_KEY"),
	}
}

type fetchSpec struct {
	source   string
	name     string
	url      string
	schema   int
	header   map[string]string
	validate func([]byte) error
}

func (c *Client) fetch(ctx context.Context, spec fetchSpec) (cache.Result, error) {
	return c.cache.Fetch(ctx, cache.Request{
		Source:        spec.source,
		Name:          spec.name,
		URL:           spec.url,
		SchemaVersion: spec.schema,
		Header:        spec.header,
		Validate:      spec.validate,
	})
}

// FetchOSVReport fetches and parses the OSV bulk tarball into advisories for
// the release codename, keyed by source package, alongside parse coverage
// and freshness. It retains every advisory; see FetchOSVReportFiltered.
func (c *Client) FetchOSVReport(ctx context.Context, codename string) (map[string][]correlate.Advisory, OSVParseReport, cache.Freshness, error) {
	return c.FetchOSVReportFiltered(ctx, codename, nil)
}

// FetchOSVReportFiltered is FetchOSVReport with an optional keep predicate
// threaded into the parse (ParseOSVAllReportFiltered): when keep is non-nil
// only advisories for kept source packages are retained, which is how a scan
// avoids materialising advisories for the thousands of packages it does not
// install. Coverage reporting is unaffected (see ParseOSVAllReportFiltered).
//
// The cache Validate hook fully parses the whole stream (parseOSVForValidation)
// before the cache promotes a download, so a tarball corrupt or truncated
// anywhere — not only before its first advisory — is rejected and never
// overwrites a good cache. To keep the archive parsed once per scan on the
// normal paths (a fallback parses each rejected candidate in turn), the
// validated result is captured in parsed* and reused here when the bytes the
// cache returned are the ones that were just validated (the common 304, fresh
// download and cache/LKG fallback paths all satisfy this); the defensive
// re-parse below only runs if that identity does not hold.
func (c *Client) FetchOSVReportFiltered(ctx context.Context, codename string, keep func(string) bool) (map[string][]correlate.Advisory, OSVParseReport, cache.Freshness, error) {
	var (
		parsedData   []byte
		parsedAdv    map[string][]correlate.Advisory
		parsedReport OSVParseReport
	)
	res, err := c.fetch(ctx, fetchSpec{source: "osv", name: "osv-all.tar.xz", url: c.OSVURL, schema: schemaOSV, validate: func(b []byte) error {
		// Drop any result captured by an earlier call this fetch (the cache may
		// validate a rejected download before validating the blob it serves) so
		// a stale parse is never held alongside the new one.
		parsedData, parsedAdv, parsedReport = nil, nil, OSVParseReport{}
		adv, report, verr := parseOSVForValidation(b, codename, keep)
		if verr != nil {
			return verr
		}
		parsedData, parsedAdv, parsedReport = b, adv, report
		return nil
	}})
	if err != nil && !res.Freshness.Available {
		return nil, OSVParseReport{}, res.Freshness, fmt.Errorf("feeds: OSV: %w", err)
	}
	refreshErr := err
	adv, report := parsedAdv, parsedReport
	if !sameSlice(parsedData, res.Data) {
		// The returned bytes were not the ones last validated (should not happen
		// for a data-bearing result; see cache.Fetch). Parse them so the result
		// always matches res.Data and corruption is still caught.
		var perr error
		adv, report, perr = parseOSVForValidation(res.Data, codename, keep)
		if perr != nil {
			// Data that cannot be parsed or carries no records for the release
			// is not a usable primary feed: report it unavailable so the engine
			// records a coverage gap instead of an empty, "complete" feed.
			res.Freshness.Available = false
			return nil, report, res.Freshness, fmt.Errorf("feeds: OSV: %w", perr)
		}
	}
	return adv, report, res.Freshness, refreshErr
}

// parseOSVForValidation fully parses an OSV archive and rejects it unless it is
// both well-formed end to end and usable. It is the single gate used for cache
// promotion (the Validate hook) and for the defensive re-parse, so a download
// corrupt or truncated anywhere in the stream is rejected before it can
// overwrite a good cache — the previous streaming check returned after the
// first usable record and so stored tails that only the full parse rejects.
//
// Memory stays bounded by threading keep through the parse: only advisories for
// installed packages are retained. Usability is judged on whether the archive
// carried ANY advisory for the release, independent of keep: with a keep
// predicate an empty retained map is a clean assessed outcome (the host installs
// nothing the archive covers) rather than an unusable feed, so emptiness alone
// must not reject it — but a genuinely empty or wrong-release archive still must.
func parseOSVForValidation(b []byte, codename string, keep func(string) bool) (map[string][]correlate.Advisory, OSVParseReport, error) {
	sawAny := false
	effKeep := keep
	if keep != nil {
		effKeep = func(pkg string) bool {
			sawAny = true
			return keep(pkg)
		}
	}
	adv, report, err := ParseOSVAllReportFiltered(bytes.NewReader(b), codename, effKeep)
	if err != nil {
		return nil, report, err
	}
	if keep == nil {
		if err := osvUsable(adv); err != nil {
			return nil, report, err
		}
	} else if !sawAny {
		return nil, report, errors.New("archive has no advisories for the target release")
	}
	return adv, report, nil
}

// osvUsable rejects an OSV archive that parsed but holds no advisory for the
// target release (an empty tarball, or records for other ecosystems only).
func osvUsable(adv map[string][]correlate.Advisory) error {
	for _, a := range adv {
		if len(a) > 0 {
			return nil
		}
	}
	return errors.New("archive has no advisories for the target release")
}

// ovalUsable rejects an OVAL document that parsed but holds no vulnerability
// definition (e.g. an empty <oval_definitions/>).
func ovalUsable(m *correlate.OVALModel) error {
	if m != nil {
		for _, d := range m.Definitions {
			if d.Class == "vulnerability" {
				return nil
			}
		}
	}
	return errors.New("document has no vulnerability definitions")
}

// FetchOVAL fetches and parses the Ubuntu CVE OVAL bzip2 feed for the release
// codename into advisories keyed by source package.
func (c *Client) FetchOVAL(ctx context.Context, codename string) (*correlate.OVALModel, cache.Freshness, error) {
	u := fmt.Sprintf("%s/com.ubuntu.%s.cve.oval.xml.bz2", strings.TrimRight(c.OVALBaseURL, "/"), codename)
	var (
		parsedData  []byte
		parsedModel *correlate.OVALModel
	)
	res, err := c.fetch(ctx, fetchSpec{
		source: "oval",
		name:   fmt.Sprintf("com.ubuntu.%s.cve.oval.xml.bz2", codename),
		url:    u,
		schema: schemaOVAL,
		// Validate the whole decompressed stream before the cache promotes a
		// download: a bzip2 blob truncated or corrupt after its first definition
		// must be rejected rather than stored over a good cache. The model is
		// captured and reused below so the feed is parsed once on the normal paths.
		validate: func(b []byte) error {
			// Drop any result captured by an earlier call this fetch (see the
			// OSV closure) so a stale parse is never held alongside the new one.
			parsedData, parsedModel = nil, nil
			m, verr := parseOVALForValidation(b, codename)
			if verr != nil {
				return verr
			}
			parsedData, parsedModel = b, m
			return nil
		},
	})
	if err != nil && !res.Freshness.Available {
		return nil, res.Freshness, fmt.Errorf("feeds: OVAL: %w", err)
	}
	refreshErr := err
	adv := parsedModel
	if !sameSlice(parsedData, res.Data) {
		var perr error
		adv, perr = parseOVALForValidation(res.Data, codename)
		if perr != nil {
			res.Freshness.Available = false // see FetchOSVReport
			return nil, res.Freshness, fmt.Errorf("feeds: OVAL: %w", perr)
		}
	}
	return adv, res.Freshness, refreshErr
}

// parseOVALForValidation fully parses an OVAL bzip2 blob and rejects it unless
// it parses end to end and carries a vulnerability definition. Like
// parseOSVForValidation it is the single gate for cache promotion and the
// defensive re-parse, so a blob corrupt anywhere in the stream is rejected
// before it can overwrite a good cache.
func parseOVALForValidation(b []byte, codename string) (*correlate.OVALModel, error) {
	m, err := ParseOVALBzip2(bytes.NewReader(b), codename)
	if err != nil {
		return nil, err
	}
	if err := ovalUsable(m); err != nil {
		return nil, err
	}
	return m, nil
}

// sameSlice reports whether b is the very slice a was captured from (same
// backing array and length), so a parse result captured during validation can
// be reused for exactly the bytes the cache returned without re-parsing.
func sameSlice(a, b []byte) bool {
	return len(a) > 0 && len(a) == len(b) && &a[0] == &b[0]
}

// FetchKEV fetches and parses the CISA KEV catalog into a known-exploited set.
func (c *Client) FetchKEV(ctx context.Context) (map[string]bool, cache.Freshness, error) {
	res, err := c.fetch(ctx, fetchSpec{
		source: "kev",
		name:   "known_exploited_vulnerabilities.json",
		url:    c.KEVURL,
		schema: schemaKEV,
		validate: func(b []byte) error {
			_, perr := ParseKEV(bytes.NewReader(b))
			return perr
		},
	})
	if err != nil {
		return nil, res.Freshness, fmt.Errorf("feeds: KEV: %w", err)
	}
	set, err := ParseKEV(bytes.NewReader(res.Data))
	if err != nil {
		return nil, res.Freshness, fmt.Errorf("feeds: KEV: %w", err)
	}
	return set, res.Freshness, nil
}

// FetchNVD fetches a single CVE's record from NVD and returns the CVSS base
// score keyed by CVE ID. An optional NVD_API_KEY raises the rate limit.
func (c *Client) FetchNVD(ctx context.Context, cveID string) (map[string]float64, cache.Freshness, error) {
	header := map[string]string{}
	if c.NVDAPIKey != "" {
		header["apiKey"] = c.NVDAPIKey
	}
	res, err := c.fetch(ctx, fetchSpec{
		source: "nvd",
		name:   "cve-" + sanitizeName(cveID),
		url:    fmt.Sprintf("%s?cveId=%s", c.NVDBaseURL, cveID),
		schema: schemaNVD,
		header: header,
		validate: func(b []byte) error {
			_, perr := ParseNVD(bytes.NewReader(b))
			return perr
		},
	})
	if err != nil {
		return nil, res.Freshness, fmt.Errorf("feeds: NVD: %w", err)
	}
	m, err := ParseNVD(bytes.NewReader(res.Data))
	if err != nil {
		return nil, res.Freshness, fmt.Errorf("feeds: NVD: %w", err)
	}
	return m, res.Freshness, nil
}

// CrossCheckTracker consults the CVE Tracker for status nuance on one source
// package: it paginates the list endpoint, fetches each CVE's detail, and
// returns any advisory carrying a status row for the release codename. It is
// fail-soft — any error is returned so the caller falls back to OSV/OVAL and
// never blocks or fabricates a status.
func (c *Client) CrossCheckTracker(ctx context.Context, sourcePackage, codename string) ([]correlate.Advisory, error) {
	ids, err := c.listPackageCVEs(ctx, sourcePackage, defaultTrackerLimit)
	if err != nil {
		return nil, err
	}
	var out []correlate.Advisory
	for _, id := range ids {
		res, err := c.fetch(ctx, fetchSpec{
			source: "cve-tracker",
			name:   "detail-" + sanitizeName(id),
			url:    fmt.Sprintf("%s/security/cves/%s.json", c.TrackerBaseURL, id),
			schema: schemaCVETracker,
			validate: func(b []byte) error {
				_, perr := parseTrackerCVE(bytesReader(b))
				return perr
			},
		})
		if err != nil {
			return nil, fmt.Errorf("feeds: CVE Tracker detail %s: %w", id, err)
		}
		cve, err := parseTrackerCVE(bytesReader(res.Data))
		if err != nil {
			return nil, err
		}
		out = append(out, advisoriesFromTrackerCVE(cve, sourcePackage, codename)...)
	}
	return out, nil
}

// PublishedSources is the exported entry point for the Launchpad remediation
// check; see publishedSources.
func (c *Client) PublishedSources(ctx context.Context, sourcePackage, codename string) (correlate.RemediationEvidence, error) {
	return c.publishedSources(ctx, sourcePackage, codename)
}

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// sanitizeName makes a cache-safe file name fragment from an arbitrary
// identifier (package name, CVE id, offset).
func sanitizeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}
