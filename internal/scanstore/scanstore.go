// Package scanstore persists the most recent HFAI scan so `hfai share` can
// render a card without re-running the whole pipeline.
//
// It is the only place HFAI writes host-derived data to disk, and it writes
// only to the user's XDG state directory ($XDG_STATE_HOME/hfai, falling back
// to ~/.local/state/hfai): a 0700 directory holding a single 0600 JSON file,
// written atomically via a temp file and rename.
//
// The stored record carries the score Result and NVD provenance, never the
// host Inventory. Save strips Explain, Components and Actions. The score
// fields retained for the share card include Score,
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
// be read, is not valid JSON, has trailing data, exceeds the size cap, has an
// unknown schema version, or omits a field the schema always emits.
var ErrCorrupt = errors.New("scanstore: saved scan is corrupt")

// Scan is the persisted record. It stores the scoring Result and the metadata
// needed to render a share card, but no host Inventory. Save writes a
// Result with Explain, Components and Actions removed, plus NVD provenance.
type NVDProvenance struct {
	CVE              string  `json:"cve"`
	SourcePackage    string  `json:"source_package"`
	InstalledVersion string  `json:"installed_version"`
	CVSSBaseScore    float64 `json:"cvss_base_score"`
	CVSSSource       string  `json:"cvss_source"`
	CVSSVersion      string  `json:"cvss_version"`
	CVSSMetricType   string  `json:"cvss_metric_type,omitempty"`
}

type Scan struct {
	SchemaVersion int             `json:"schema_version"`
	RunAt         string          `json:"run_at"` // RFC3339, UTC
	HFAIVersion   string          `json:"hfai_version"`
	Result        score.Result    `json:"result"`
	Findings      []NVDProvenance `json:"findings,omitempty"`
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
// Save removes Explain, Components and Actions from the score result. It never follows a symlink in place of the state
// directory, tightens a too-wide directory back to 0700, and enforces the same
// 8 MiB cap as Load before replacing the previous file.
func Save(s Scan) error {
	s.SchemaVersion = SchemaVersion
	// Drop scoring detail; NVD provenance is stored separately.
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
// non-regular file in its place, an unreadable or oversized file, invalid JSON
// or trailing data, an unknown schema version, a record missing a field the
// schema always emits, or a record that is not internally sane.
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
	// json.Unmarshal parses a single JSON value and rejects any trailing
	// non-whitespace, so a record with garbage appended is reported as corrupt.
	if err := json.Unmarshal(data, &s); err != nil {
		return Scan{}, fmt.Errorf("%w: parse: %v", ErrCorrupt, err)
	}
	// Gate on the format version before requiring fields: a future schema may
	// rename or drop them, so it is reported as an unknown version, not as a
	// missing field.
	if s.SchemaVersion != SchemaVersion {
		return Scan{}, fmt.Errorf("%w: unknown schema version %d", ErrCorrupt, s.SchemaVersion)
	}
	if err := requireFields(data); err != nil {
		return Scan{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	if err := validateScan(s); err != nil {
		return Scan{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	return s, nil
}

// requireFields rejects a record that parses but omits (or nulls) a field the
// schema always emits. Save writes every one of these on every record, so an
// absent field means the file was truncated or hand-edited, not written by us:
// treat it as corrupt and re-scan rather than let a missing field read as a
// zero value (a missing score and counts would otherwise render a zero-risk
// "LOW"/"HIGH confidence" card). Decoding into pointer fields distinguishes
// present-but-zero (non-nil) from absent-or-null (nil); Level stays optional
// here because validateScan already requires it on an available result.
func requireFields(data []byte) error {
	type reqCounts struct {
		Critical *int `json:"critical"`
		High     *int `json:"high"`
		Medium   *int `json:"medium"`
	}
	type reqResult struct {
		Score       *int       `json:"score"`
		Verdict     *string    `json:"verdict"`
		Confidence  *string    `json:"confidence"`
		Unavailable *bool      `json:"unavailable"`
		Resolved    *int       `json:"resolved"`
		Checked     *int       `json:"checked"`
		Counts      *reqCounts `json:"counts"`
	}
	type reqScan struct {
		SchemaVersion *int       `json:"schema_version"`
		RunAt         *string    `json:"run_at"`
		HFAIVersion   *string    `json:"hfai_version"`
		Result        *reqResult `json:"result"`
	}
	var sh reqScan
	if err := json.Unmarshal(data, &sh); err != nil {
		return fmt.Errorf("decode: %v", err)
	}
	switch {
	case sh.SchemaVersion == nil:
		return fmt.Errorf("missing schema_version")
	case sh.RunAt == nil:
		return fmt.Errorf("missing run_at")
	case sh.HFAIVersion == nil:
		return fmt.Errorf("missing hfai_version")
	case sh.Result == nil:
		return fmt.Errorf("missing result")
	}
	switch r := sh.Result; {
	case r.Score == nil:
		return fmt.Errorf("missing result.score")
	case r.Verdict == nil:
		return fmt.Errorf("missing result.verdict")
	case r.Confidence == nil:
		return fmt.Errorf("missing result.confidence")
	case r.Unavailable == nil:
		return fmt.Errorf("missing result.unavailable")
	case r.Resolved == nil:
		return fmt.Errorf("missing result.resolved")
	case r.Checked == nil:
		return fmt.Errorf("missing result.checked")
	case r.Counts == nil:
		return fmt.Errorf("missing result.counts")
	}
	switch c := sh.Result.Counts; {
	case c.Critical == nil:
		return fmt.Errorf("missing counts.critical")
	case c.High == nil:
		return fmt.Errorf("missing counts.high")
	case c.Medium == nil:
		return fmt.Errorf("missing counts.medium")
	}
	return nil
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
