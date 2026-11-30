package cache

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
)

// FetchValidatedVersion fetches a small version descriptor before replacing a
// cached blob. validate must check both the descriptor and the complete blob.
// A failed refresh leaves the previous validated blob available as fallback.
func (c *Cache) FetchValidatedVersion(ctx context.Context, r Request, descriptorURL string, version func([]byte) (string, error), validate func([]byte, []byte) error) (Result, error) {
	return c.FetchValidatedVersionIndexed(ctx, r, descriptorURL, version, validate, nil)
}

// FetchValidatedVersionIndexed permits a derived, version-bound cache to validate cached blobs.
func (c *Cache) FetchValidatedVersionIndexed(ctx context.Context, r Request, descriptorURL string, version func([]byte) (string, error), validate func([]byte, []byte) error, cached func([]byte, []byte, string) error) (Result, error) {
	if err := ensureSourceDir(c, r); err != nil {
		return Result{}, err
	}
	old, data, _ := c.loadChecked(r, c.blobPath(r), c.metaPath(r))
	_, descriptor, _, err := c.doRequest(ctx, Request{Source: r.Source, URL: descriptorURL}, nil)
	var v string
	if err == nil {
		v, err = version(descriptor)
	}
	if err == nil && old != nil && old.ContentHash == v {
		check := validate
		if cached != nil {
			check = func(d, b []byte) error { return cached(d, b, old.ContentHash) }
		}
		if err = check(descriptor, data); err == nil {
			old.FetchedAt = c.now()
			if e := writeMeta(c.metaPath(r), old); e != nil {
				return Result{}, e
			}
			return Result{Data: data, ContentHash: old.ContentHash, NotModified: true, Freshness: c.freshness(r.Source, old.FetchedAt)}, nil
		}
	}
	if err == nil {
		var body []byte
		_, body, _, err = c.doRequest(ctx, r, nil)
		if err == nil {
			err = validate(descriptor, body)
		}
		if err == nil {
			if old != nil {
				_ = c.promoteLKG(r, data, old)
			}
			m := &meta{Source: r.Source, URL: r.URL, FetchedAt: c.now(), SchemaVersion: r.SchemaVersion, Checksum: checksum(body), ContentHash: v}
			if e := c.store(r, body, m); e != nil {
				return Result{}, e
			}
			return Result{Data: body, ContentHash: v, Freshness: c.freshness(r.Source, m.FetchedAt)}, nil
		}
	}
	// Cached bytes carry their own checksum and were fully validated at write.
	// Reparse on serving to detect any independently malformed cached content.
	fallback := func(m *meta, b []byte) (Result, bool) {
		if m == nil {
			return Result{}, false
		}
		var validationErr error
		if cached != nil {
			validationErr = cached(nil, b, m.ContentHash)
		} else if r.Validate != nil {
			validationErr = r.Validate(b)
		}
		if validationErr != nil {
			return Result{}, false
		}
		fr := c.freshness(r.Source, m.FetchedAt)
		fr.Stale = true
		return Result{Data: b, ContentHash: m.ContentHash, Freshness: fr, UsedLKG: true}, fr.Available
	}
	if result, ok := fallback(old, data); ok {
		return result, err
	}
	if m, b, e := c.loadChecked(r, c.lkgBlobPath(r), c.lkgMetaPath(r)); e == nil {
		if result, ok := fallback(m, b); ok {
			return result, err
		}
	}
	return Result{Freshness: Freshness{Source: r.Source}}, fmt.Errorf("cache: %s unavailable: %w", r.Source, err)
}

func ensureSourceDir(c *Cache, r Request) error {
	return os.MkdirAll(filepath.Join(c.cfg.Root, r.Source), 0o755)
}
