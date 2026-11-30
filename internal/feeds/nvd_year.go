package feeds

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/jotadcc/hfai/internal/cache"
)

const DefaultNVDFeedURL = "https://nvd.nist.gov/feeds/json/cve/2.0"

type nvdMeta struct {
	size, gzSize int64
	hash         string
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
	return nvdMeta{size, gz, hash}, nil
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

// FetchNVDYear returns selected scores from one fully validated yearly feed.
func (c *Client) FetchNVDYear(ctx context.Context, year string, wanted map[string]bool) (map[string]NVDSeverity, cache.Freshness, error) {
	name := "nvdcve-2.0-" + year
	url := strings.TrimRight(c.NVDFeedURL, "/") + "/" + name
	validateCached := func(b []byte) error { _, err := parseNVDGzip(b, map[string]bool{}, nil); return err }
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
	res, err := c.cache.FetchValidatedVersionIndexed(ctx, cache.Request{Source: "nvd", Name: name + ".json.gz", URL: url + ".json.gz", SchemaVersion: 1, Validate: validateCached}, url+".meta", func(b []byte) (string, error) { m, e := parseNVDMeta(b); return m.hash, e }, func(meta, body []byte) error {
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
