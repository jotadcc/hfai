// Package scanstore persists the most recent HFAI scan so `hfai share` can
// render a card without re-running the whole pipeline.
//
// It is the only place HFAI writes host-derived data to disk, and it writes
// only to the user's XDG state directory ($XDG_STATE_HOME/hfai, falling back
// to ~/.local/state/hfai): a 0700 directory holding a single 0600 JSON file,
// written atomically via a temp file and rename.
//
// The stored record is deliberately card-sized. It carries only the score
// Result (never the host Inventory), and Save strips the three Result fields
// that hold package names and CVE ids — Explain, Components and Actions — before
// anything reaches disk. What remains is what the share card needs: Score,
// Level, Verdict, Confidence, Unavailable, Gaps, Notes, Resolved, Checked and
// the aggregate Counts.
//
// Save never follows a symlink in place of the state directory and keeps it
// 0700; Load never opens a symlink or a non-regular file in place of the scan
// and validates the record before returning it, so a tampered or incompatible
// file is reported as corrupt rather than mis-read.
package scanstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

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
// needed to render a share card, but no host Inventory. Save writes a
// card-sized Result: Explain, Components and Actions (which hold package names
// and CVE ids) are zeroed before the record is persisted.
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

// Path returns the full path to the scan file. Callers use it to avoid writing
// over the saved scan.
func Path() (string, error) { return path() }

// Save writes s to the state directory, creating it (0700) if needed. The file
// is written 0600 and atomically (temp file + rename), so a concurrent crash
// leaves the previous valid file untouched. Save stamps s.SchemaVersion.
//
// Save persists a card-sized record: Explain, Components and Actions (which
// carry package names and CVE ids) are zeroed first, leaving only the fields
// the share card needs. It never follows a symlink in place of the state
// directory, tightens a too-wide directory back to 0700, and enforces the same
// 8 MiB cap as Load before replacing the previous file.
func Save(s Scan) error {
	s.SchemaVersion = SchemaVersion
	// Drop the per-CVE detail: it holds package names and CVE ids the card
	// never shows and must not reach disk.
	s.Result.Explain = score.Explain{}
	s.Result.Components = nil
	s.Result.Actions = nil

	dir, err := Dir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("scanstore: create state directory: %w", err)
	}
	// Never follow a symlink standing in for the state directory, and keep it
	// 0700 if it already existed with wider permissions.
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("scanstore: inspect state directory: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("scanstore: state directory %q is a symlink", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("scanstore: state path %q is not a directory", dir)
	}
	if fi.Mode().Perm()&^0o700 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("scanstore: tighten state directory permissions: %w", err)
		}
	}

	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("scanstore: marshal scan: %w", err)
	}
	if len(data) > maxFileSize {
		return fmt.Errorf("scanstore: scan record exceeds %d bytes", maxFileSize)
	}
	return writeFileAtomic(filepath.Join(dir, fileName), data)
}

// Load reads the most recent scan. It returns ErrNoScan when no file exists and
// ErrCorrupt (wrapped) when the file exists but cannot be used: a symlink or
// non-regular file in its place, an unreadable or oversized file, invalid JSON,
// an unknown schema version, or a record that is not internally sane.
func Load() (Scan, error) {
	p, err := path()
	if err != nil {
		return Scan{}, err
	}
	// Never open a symlink or a non-regular file (FIFO, device, directory) in
	// place of the scan file: it is corrupt, not a scan, and must not be read.
	fi, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Scan{}, ErrNoScan
		}
		return Scan{}, fmt.Errorf("%w: stat: %v", ErrCorrupt, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return Scan{}, fmt.Errorf("%w: scan file is a symlink", ErrCorrupt)
	}
	if !fi.Mode().IsRegular() {
		return Scan{}, fmt.Errorf("%w: scan file is not a regular file", ErrCorrupt)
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
	if err := validateScan(s); err != nil {
		return Scan{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	return s, nil
}

// validateScan rejects a parsed-but-insane record: a RunAt that is not RFC3339,
// an empty version, or a Result whose level, score, confidence or counts are
// out of range. Such a file is treated as corrupt so share re-scans rather than
// rendering a nonsensical card.
func validateScan(s Scan) error {
	if _, err := time.Parse(time.RFC3339, s.RunAt); err != nil {
		return fmt.Errorf("invalid run_at %q", s.RunAt)
	}
	if s.HFAIVersion == "" {
		return fmt.Errorf("missing hfai_version")
	}
	r := s.Result
	switch r.Level {
	case score.LevelLow, score.LevelModerate, score.LevelHigh, score.LevelCritical:
	case "":
		if !r.Unavailable {
			return fmt.Errorf("empty level on an available result")
		}
	default:
		return fmt.Errorf("invalid level %q", r.Level)
	}
	if !r.Unavailable && (r.Score < 0 || r.Score > 100) {
		return fmt.Errorf("score %d out of range", r.Score)
	}
	switch r.Confidence {
	case score.ConfidenceHigh, score.ConfidenceMedium, score.ConfidenceLow:
	default:
		return fmt.Errorf("invalid confidence %q", r.Confidence)
	}
	if r.Counts.Critical < 0 || r.Counts.High < 0 || r.Counts.Medium < 0 {
		return fmt.Errorf("negative count")
	}
	return nil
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
