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
// The cache Validate hook is the cheap osvArchiveUsable streaming check rather
// than a full parse, so the archive is decompressed and parsed once per scan
// (here) instead of twice (validate + use).
func (c *Client) FetchOSVReportFiltered(ctx context.Context, codename string, keep func(string) bool) (map[string][]correlate.Advisory, OSVParseReport, cache.Freshness, error) {
	res, err := c.fetch(ctx, fetchSpec{source: "osv", name: "osv-all.tar.xz", url: c.OSVURL, schema: schemaOSV, validate: func(b []byte) error {
		return osvArchiveUsable(bytes.NewReader(b), codename)
	}})
	if err != nil && !res.Freshness.Available {
		return nil, OSVParseReport{}, res.Freshness, fmt.Errorf("feeds: OSV: %w", err)
	}
	refreshErr := err
	adv, report, err := ParseOSVAllReportFiltered(bytes.NewReader(res.Data), codename, keep)
	if err == nil && keep == nil {
		// osvUsable rejects an archive with no advisory for the release. It is
		// only meaningful on the unfiltered path: with a keep predicate an empty
		// result means the host installs nothing the archive carries an advisory
		// for (a clean, assessed outcome), not an unusable feed — and the archive
		// itself was already confirmed usable by the osvArchiveUsable validate
		// hook before res.Data was returned.
		err = osvUsable(adv)
	}
	if err != nil {
		// Data that cannot be parsed or carries no records for the release
		// is not a usable primary feed: report it unavailable so the engine
		// records a coverage gap instead of an empty, "complete" feed.
		res.Freshness.Available = false
		return nil, report, res.Freshness, fmt.Errorf("feeds: OSV: %w", err)
	}
	return adv, report, res.Freshness, refreshErr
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
	res, err := c.fetch(ctx, fetchSpec{
		source: "oval",
		name:   fmt.Sprintf("com.ubuntu.%s.cve.oval.xml.bz2", codename),
		url:    u,
		schema: schemaOVAL,
		validate: func(b []byte) error {
			return ovalArchiveUsable(bytes.NewReader(b))
		},
	})
	if err != nil && !res.Freshness.Available {
		return nil, res.Freshness, fmt.Errorf("feeds: OVAL: %w", err)
	}
	refreshErr := err
	adv, err := ParseOVALBzip2(bytes.NewReader(res.Data), codename)
	if err == nil {
		err = ovalUsable(adv)
	}
	if err != nil {
		res.Freshness.Available = false // see FetchOSVReport
		return nil, res.Freshness, fmt.Errorf("feeds: OVAL: %w", err)
	}
	return adv, res.Freshness, refreshErr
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
