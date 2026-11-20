// Package scanstore persists the most recent HFAI scan so `hfai share` can
// render a card without re-running the whole pipeline.
//
// It is the only place HFAI writes host-derived data to disk, and it writes
// only to the user's XDG state directory ($XDG_STATE_HOME/hfai, falling back
// to ~/.local/state/hfai): a 0700 directory holding a single 0600 JSON file,
// written atomically via a temp file and rename. The stored record carries
// only the score Result (deliberately not the host Inventory): the share card
// needs the result, not the package list.
package scanstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/jotadcc/hfai/internal/score"
)

// SchemaVersion is the on-disk format version. Save stamps it; Load rejects any
// other value as corrupt so a future HFAI re-scans rather than mis-reads an
// incompatible file.
const SchemaVersion = 1

// maxFileSize caps the scan file. A larger file is treated as corrupt rather
// than read into memory; a real scan record is far smaller.
const maxFileSize = 8 << 20 // 8 MiB

const fileName = "scan.json"

// ErrNoScan is returned by Load when no scan file exists yet.
var ErrNoScan = errors.New("scanstore: no saved scan")

// ErrCorrupt is returned (wrapped) by Load when the scan file exists but cannot
// be read, is not valid JSON, exceeds the size cap, or has an unknown schema
// version.
var ErrCorrupt = errors.New("scanstore: saved scan is corrupt")

// Scan is the persisted record. It stores the scoring Result and the metadata
// needed to render a share card, but no host Inventory.
type Scan struct {
	SchemaVersion int          `json:"schema_version"`
	RunAt         string       `json:"run_at"` // RFC3339, UTC
	HFAIVersion   string       `json:"hfai_version"`
	Result        score.Result `json:"result"`
}

// Dir resolves the state directory: $XDG_STATE_HOME/hfai when XDG_STATE_HOME is
// an absolute path, otherwise ~/.local/state/hfai. A relative XDG_STATE_HOME is
// ignored per the XDG Base Directory spec.
func Dir() (string, error) {
	if xdg := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(xdg) {
		return filepath.Join(xdg, "hfai"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("scanstore: resolve home directory: %w", err)
	}
	return filepath.Join(home, ".local", "state", "hfai"), nil
}

func path() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, fileName), nil
}

// Save writes s to the state directory, creating it (0700) if needed. The file
// is written 0600 and atomically (temp file + rename), so a concurrent crash
// leaves the previous valid file untouched. Save stamps s.SchemaVersion.
func Save(s Scan) error {
	s.SchemaVersion = SchemaVersion
	dir, err := Dir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("scanstore: create state directory: %w", err)
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("scanstore: marshal scan: %w", err)
	}
	return writeFileAtomic(filepath.Join(dir, fileName), data)
}

// Load reads the most recent scan. It returns ErrNoScan when no file exists and
// ErrCorrupt (wrapped) when the file exists but cannot be used.
func Load() (Scan, error) {
	p, err := path()
	if err != nil {
		return Scan{}, err
	}
	f, err := os.Open(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Scan{}, ErrNoScan
		}
		return Scan{}, fmt.Errorf("%w: open: %v", ErrCorrupt, err)
	}
	defer f.Close()

	// Read one byte past the cap so an oversized file is detected, not parsed.
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return Scan{}, fmt.Errorf("%w: read: %v", ErrCorrupt, err)
	}
	if len(data) > maxFileSize {
		return Scan{}, fmt.Errorf("%w: file exceeds %d bytes", ErrCorrupt, maxFileSize)
	}

	var s Scan
	if err := json.Unmarshal(data, &s); err != nil {
		return Scan{}, fmt.Errorf("%w: parse: %v", ErrCorrupt, err)
	}
	if s.SchemaVersion != SchemaVersion {
		return Scan{}, fmt.Errorf("%w: unknown schema version %d", ErrCorrupt, s.SchemaVersion)
	}
	return s, nil
}

// writeFileAtomic writes data to a 0600 temp file in the target directory, then
// renames it over path, so a reader never sees a half-written file.
func writeFileAtomic(target string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(target), ".scan-*.tmp")
	if err != nil {
		return fmt.Errorf("scanstore: create temp file: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("scanstore: set file mode: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("scanstore: write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("scanstore: close temp file: %w", err)
	}
	if err := os.Rename(name, target); err != nil {
		return fmt.Errorf("scanstore: rename temp file: %w", err)
	}
	return nil
}
