package feeds

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jotadcc/hfai/internal/cache"
)

const DefaultNVDFeedURL = "https://nvd.nist.gov/feeds/json/cve/2.0"

// DefaultNVDUpdateTimeout bounds a single yearly/modified/recent NVD download
// during hfai update. The current-year feed was about 51 MB compressed on
// 2026-12-01; the 90s default request timeout can be tight for it.
const DefaultNVDUpdateTimeout = 10 * time.Minute

type nvdMeta struct {
	size, gzSize int64
	hash         string
	lastModified string
}

func parseNVDMeta(b []byte) (nvdMeta, error) {
	values := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok {
			values[k] = strings.TrimSpace(v)
		}
	}
	size, e1 := strconv.ParseInt(values["size"], 10, 64)
	gz, e2 := strconv.ParseInt(values["gzSize"], 10, 64)
	hash := strings.ToLower(values["sha256"])
	decoded, e3 := hex.DecodeString(hash)
	if e1 != nil || e2 != nil || e3 != nil || size <= 0 || gz <= 0 || len(decoded) != sha256.Size {
		return nvdMeta{}, fmt.Errorf("invalid NVD metadata")
	}
	return nvdMeta{size, gz, hash, values["lastModifiedDate"]}, nil
}
func parseNVDGzip(b []byte, wanted map[string]bool, m *nvdMeta) (map[string]NVDSeverity, error) {
	if m != nil && int64(len(b)) != m.gzSize {
		return nil, fmt.Errorf("NVD gzip size mismatch")
	}
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	h := sha256.New()
	count := &countReader{r: io.TeeReader(gz, h)}
	scores, err := ParseNVDSelected(count, wanted)
	if err != nil {
		return nil, err
	}
	if m != nil && (count.n != m.size || hex.EncodeToString(h.Sum(nil)) != m.hash) {
		return nil, fmt.Errorf("NVD uncompressed size or checksum mismatch")
	}
	return scores, nil
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(b []byte) (int, error) { n, e := c.r.Read(b); c.n += int64(n); return n, e }

func nvdYearRequest(c *Client, year string) cache.Request {
	name := "nvdcve-2.0-" + year
	url := strings.TrimRight(c.NVDFeedURL, "/") + "/" + name
	validateCached := func(b []byte) error { _, err := parseNVDGzip(b, map[string]bool{}, nil); return err }
	return cache.Request{Source: "nvd", Name: name + ".json.gz", URL: url + ".json.gz", SchemaVersion: schemaNVD, Timeout: c.NVDUpdateTimeout, Validate: validateCached}
}

// FetchNVDYearForUpdate downloads, validates and caches one yearly feed, (re)building
// its compact per-year index, and returns the selected scores. It is the only
// NVD path that performs network I/O for yearly feeds; hfai update drives it,
// and hfai scan never does (scan enrichment reads locally via LocalNVDYear). An
// unchanged descriptor avoids the gzip download; a failed refresh keeps the
// previous validated cache/index as last-known-good.
func (c *Client) FetchNVDYearForUpdate(ctx context.Context, year string, wanted map[string]bool) (map[string]NVDSeverity, cache.Freshness, error) {
	name := "nvdcve-2.0-" + year
	url := strings.TrimRight(c.NVDFeedURL, "/") + "/" + name
	var scores map[string]NVDSeverity
	indexName := name + ".index.jsonl"
	useIndex := func(descriptor, body []byte, tag string) error {
		scores = nil
		if f, e := c.cache.ReadDerived("nvd", indexName); e == nil {
			var readErr error
			scores, readErr = readNVDIndex(f, tag, descriptor, len(body), wanted)
			f.Close()
			if readErr == nil {
				return nil
			}
		}
		writeErr := c.cache.WriteDerived("nvd", indexName, func(w io.Writer) error {
			var e error
			scores, e = writeNVDIndex(w, body, descriptor, tag, wanted)
			return e
		})
		if writeErr != nil {
			var m *nvdMeta
			if descriptor != nil {
				parsed, e := parseNVDMeta(descriptor)
				if e != nil {
					return e
				}
				m = &parsed
			}
			var e error
			scores, e = parseNVDGzip(body, wanted, m)
			return e
		}
		return nil
	}
	res, err := c.cache.FetchValidatedVersionIndexed(ctx, nvdYearRequest(c, year), url+".meta", func(b []byte) (string, error) { m, e := parseNVDMeta(b); return m.hash, e }, func(meta, body []byte) error {
		m, e := parseNVDMeta(meta)
		if e != nil {
			return e
		}
		_, e = parseNVDGzip(body, map[string]bool{}, &m)
		return e
	}, useIndex)
	if !res.Freshness.Available {
		return nil, res.Freshness, err
	}
	if scores == nil {
		// A newly downloaded feed was already fully validated.
		e := useIndex(nil, res.Data, res.ContentHash)
		if e != nil {
			scores, e = parseNVDGzip(res.Data, wanted, nil)
			if e != nil {
				return nil, res.Freshness, e
			}
		}
	}
	return scores, res.Freshness, err
}

// LocalNVDYear reads the selected scores for one year from the local cache with
// no network I/O: it reads the compact per-year index when present and valid,
// otherwise rebuilds it from the locally validated .gz blob (last-known-good
// included). It returns ok=false when there is no usable local base for the
// year, so scan enrichment can fail soft and leave findings at the uncertainty
// floor rather than reaching for the network (docs/architecture.md: scan never
// fetches NVD).
func (c *Client) LocalNVDYear(year string, wanted map[string]bool) (map[string]NVDSeverity, bool, error) {
	dir, generation := c.nvdPublishedDir()
	return c.localNVDYearAt(dir, generation, year, wanted)
}

func (c *Client) localNVDYearAt(dir string, generation bool, year string, wanted map[string]bool) (map[string]NVDSeverity, bool, error) {
	name := "nvdcve-2.0-" + year
	if generation {
		body, err := os.ReadFile(filepath.Join(dir, name+".json.gz"))
		if err != nil {
			return nil, false, err
		}
		descriptor, err := os.ReadFile(filepath.Join(dir, name+".meta"))
		if err != nil {
			return nil, false, err
		}
		m, err := parseNVDMeta(descriptor)
		if err != nil {
			return nil, false, err
		}
		if f, e := os.Open(filepath.Join(dir, name+".index.jsonl")); e == nil {
			scores, readErr := readNVDIndex(f, m.hash, descriptor, len(body), wanted)
			f.Close()
			if readErr == nil {
				return scores, true, nil
			}
		}
		scores, err := parseNVDGzip(body, wanted, &m)
		return scores, err == nil, err
	}
	data, tag, err := c.cache.LoadCached(nvdYearRequest(c, year))
	if err != nil {
		return nil, false, err
	}
	gzSize := len(data)
	indexName := name + ".index.jsonl"
	if f, e := c.cache.ReadDerived("nvd", indexName); e == nil {
		scores, readErr := readNVDIndex(f, tag, nil, gzSize, wanted)
		f.Close()
		if readErr == nil {
			return scores, true, nil
		}
	}
	// Index missing or corrupt: rebuild it from the validated blob.
	var scores map[string]NVDSeverity
	writeErr := c.cache.WriteDerived("nvd", indexName, func(w io.Writer) error {
		var e error
		scores, e = writeNVDIndex(w, data, nil, tag, wanted)
		return e
	})
	if writeErr != nil {
		// Could not persist an index (e.g. read-only cache): parse the blob
		// directly so enrichment still works, without the on-disk index.
		s, e := parseNVDGzip(data, wanted, nil)
		if e != nil {
			return nil, false, e
		}
		return s, true, nil
	}
	return scores, true, nil
}

// hasNVDYearBlob reports whether a validated yearly .gz blob is present locally.
func (c *Client) hasNVDYearBlob(year string) bool {
	if dir, generation := c.nvdPublishedDir(); generation {
		name := "nvdcve-2.0-" + year
		raw, err := os.ReadFile(filepath.Join(dir, name+".meta"))
		if err != nil {
			return false
		}
		m, err := parseNVDMeta(raw)
		if err != nil {
			return false
		}
		st, err := os.Stat(filepath.Join(dir, name+".json.gz"))
		return err == nil && st.Size() == m.gzSize
	}
	_, _, err := c.cache.LoadCached(nvdYearRequest(c, year))
	return err == nil
}

// presentNVDYears lists the yearly feeds that have a checksum-validated local
// blob (primary or last-known-good), sorted. A mere matching filename is not
// enough: a junk or truncated file must not be treated as a usable database.
func (c *Client) presentNVDYears() []string {
	dir, _ := c.nvdPublishedDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var years []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		y, ok := nvdYearFromBlobName(e.Name())
		if ok && c.hasNVDYearBlob(y) {
			years = append(years, y)
		}
	}
	sort.Strings(years)
	return years
}

// nvdYearFromBlobName extracts "YYYY" from "nvdcve-2.0-YYYY.json.gz", rejecting
// the modified/recent feeds and every sidecar (.meta.json, .lkg, .index.jsonl).
func nvdYearFromBlobName(name string) (string, bool) {
	const prefix, suffix = "nvdcve-2.0-", ".json.gz"
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) {
		return "", false
	}
	y := name[len(prefix) : len(name)-len(suffix)]
	if len(y) != 4 {
		return "", false
	}
	if _, err := strconv.Atoi(y); err != nil {
		return "", false
	}
	return y, true
}

var errNoLocalNVDBase = errors.New("no local NVD database")
