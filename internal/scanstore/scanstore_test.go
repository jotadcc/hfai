package scanstore

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/jotadcc/hfai/internal/score"
)

// sampleScan is synthetic test data.
func sampleScan() Scan {
	return Scan{
		SchemaVersion: SchemaVersion,
		RunAt:         "2026-11-20T12:00:00Z",
		HFAIVersion:   "v0.1.0",
		Result: score.Result{
			Score:       62,
			Level:       score.LevelHigh,
			Verdict:     "synthetic verdict",
			Confidence:  score.ConfidenceHigh,
			Unavailable: false,
			Resolved:    3,
			Checked:     3,
			Counts:      score.Counts{Critical: 1, High: 2, Medium: 3},
		},
	}
}

// writeFile puts raw bytes at the scan path, creating the state directory.
func writeFile(t *testing.T, data []byte) string {
	t.Helper()
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, fileName)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSaveLoadRoundTrip(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	want := sampleScan()
	if err := Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round-trip mismatch:\n got %+v\nwant %+v", got, want)
	}
}

// Save stamps the schema version even when the caller leaves it zero.
func TestSaveStampsSchemaVersion(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	s := sampleScan()
	s.SchemaVersion = 0
	if err := Save(s); err != nil {
		t.Fatal(err)
	}
	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.SchemaVersion != SchemaVersion {
		t.Fatalf("schema version = %d, want %d", got.SchemaVersion, SchemaVersion)
	}
}

func TestPermissions(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_STATE_HOME", base)
	if err := Save(sampleScan()); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "hfai")
	di, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %o, want 700", di.Mode().Perm())
	}
	fi, err := os.Stat(filepath.Join(dir, fileName))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %o, want 600", fi.Mode().Perm())
	}
}

func TestDirXDGAbsolute(t *testing.T) {
	abs := t.TempDir()
	t.Setenv("XDG_STATE_HOME", abs)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(abs, "hfai"); dir != want {
		t.Fatalf("Dir() = %q, want %q", dir, want)
	}
}

// A relative XDG_STATE_HOME is ignored; Dir falls back to ~/.local/state/hfai.
func TestDirXDGFallback(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, xdg := range []string{"", "relative/state"} {
		t.Setenv("XDG_STATE_HOME", xdg)
		dir, err := Dir()
		if err != nil {
			t.Fatal(err)
		}
		if want := filepath.Join(home, ".local", "state", "hfai"); dir != want {
			t.Fatalf("XDG_STATE_HOME=%q: Dir() = %q, want %q", xdg, dir, want)
		}
	}
}

func TestLoadMissing(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	if _, err := Load(); !errors.Is(err, ErrNoScan) {
		t.Fatalf("err = %v, want ErrNoScan", err)
	}
}

func TestLoadCorrupt(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	writeFile(t, []byte("{not json"))
	if _, err := Load(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("err = %v, want ErrCorrupt", err)
	}
}

func TestLoadUnknownSchema(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	writeFile(t, []byte(`{"schema_version":999,"run_at":"2026-11-20T12:00:00Z"}`))
	_, err := Load()
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("err = %v, want ErrCorrupt", err)
	}
	if !strings.Contains(err.Error(), "schema version") {
		t.Fatalf("err = %v, want schema version mention", err)
	}
}

func TestLoadOversize(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	writeFile(t, make([]byte, maxFileSize+1))
	if _, err := Load(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("err = %v, want ErrCorrupt", err)
	}
}

// Save persists a card-sized record: Explain, Components and Actions are
// dropped (they carry package names and CVE ids), while the rest round-trips.
// The synthetic package/CVE strings must appear nowhere in the file.
func TestSaveStripsPerCVEDetail(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	const pkg, cve = "zzsynthpkgdistinct", "CVE-ZZSYNTH-4242"
	in := sampleScan()
	in.Result.Explain = score.Explain{Contributions: []score.Contribution{{CVE: cve, Component: pkg}}, Final: 62}
	in.Result.Components = []score.Component{{Name: pkg, Findings: 1, Highest: 10}}
	in.Result.Actions = []score.Action{{Component: pkg, Status: "needed", CVEs: 1, Findings: 1}}
	if err := Save(in); err != nil {
		t.Fatal(err)
	}
	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want := sampleScan() // the card-sized fields, with the detail emptied
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round-trip mismatch:\n got %+v\nwant %+v", got, want)
	}
	data, err := os.ReadFile(filepath.Join(mustDir(t), fileName))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{pkg, cve} {
		if strings.Contains(string(data), s) {
			t.Fatalf("stored file leaks %q:\n%s", s, data)
		}
	}
}

// Save refuses to follow a symlink in place of the state directory.
func TestSaveRejectsSymlinkDir(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_STATE_HOME", base)
	target := filepath.Join(t.TempDir(), "real")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(base, "hfai")); err != nil {
		t.Fatal(err)
	}
	if err := Save(sampleScan()); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("err = %v, want a symlink refusal", err)
	}
	// Nothing was written through the symlink.
	if _, err := os.Stat(filepath.Join(target, fileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wrote through the symlink: %v", err)
	}
}

// Save tightens a state directory that already exists with wide permissions.
func TestSaveTightensWideDir(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_STATE_HOME", base)
	dir := filepath.Join(base, "hfai")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil { // beat umask
		t.Fatal(err)
	}
	if err := Save(sampleScan()); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %o, want 700", fi.Mode().Perm())
	}
}

// Load treats a FIFO (or any non-regular file) in place of the scan as corrupt
// without opening it.
func TestLoadRejectsFIFO(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	dir := mustDir(t)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, fileName), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("err = %v, want ErrCorrupt", err)
	}
}

// Load treats a symlink in place of the scan as corrupt without following it.
func TestLoadRejectsSymlink(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	dir := mustDir(t)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(dir, "real.json")
	if err := os.WriteFile(real, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(dir, fileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("err = %v, want ErrCorrupt", err)
	}
}

// Load rejects a parsed-but-insane record (item 6): bad timestamp, level,
// score, confidence, count or an empty version.
func TestLoadRejectsInsaneRecord(t *testing.T) {
	cases := map[string]string{
		"bad run_at":     `{"schema_version":1,"run_at":"not-a-date","hfai_version":"dev","result":{"level":"LOW","score":10,"confidence":"HIGH"}}`,
		"empty version":  `{"schema_version":1,"run_at":"2026-11-20T12:00:00Z","hfai_version":"","result":{"level":"LOW","score":10,"confidence":"HIGH"}}`,
		"bad level":      `{"schema_version":1,"run_at":"2026-11-20T12:00:00Z","hfai_version":"dev","result":{"level":"SEVERE","score":10,"confidence":"HIGH"}}`,
		"empty level":    `{"schema_version":1,"run_at":"2026-11-20T12:00:00Z","hfai_version":"dev","result":{"level":"","score":10,"confidence":"HIGH"}}`,
		"score high":     `{"schema_version":1,"run_at":"2026-11-20T12:00:00Z","hfai_version":"dev","result":{"level":"LOW","score":101,"confidence":"HIGH"}}`,
		"score negative": `{"schema_version":1,"run_at":"2026-11-20T12:00:00Z","hfai_version":"dev","result":{"level":"LOW","score":-1,"confidence":"HIGH"}}`,
		"bad confidence": `{"schema_version":1,"run_at":"2026-11-20T12:00:00Z","hfai_version":"dev","result":{"level":"LOW","score":10,"confidence":"MAYBE"}}`,
		"negative count": `{"schema_version":1,"run_at":"2026-11-20T12:00:00Z","hfai_version":"dev","result":{"level":"LOW","score":10,"confidence":"HIGH","counts":{"critical":-1}}}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_STATE_HOME", t.TempDir())
			writeFile(t, []byte(body))
			if _, err := Load(); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("err = %v, want ErrCorrupt", err)
			}
		})
	}
}

// An unavailable result with an empty level is valid (score is NoScore).
func TestLoadAcceptsUnavailable(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	writeFile(t, []byte(`{"schema_version":1,"run_at":"2026-11-20T12:00:00Z","hfai_version":"dev","result":{"level":"","score":-1,"unavailable":true,"confidence":"LOW"}}`))
	if _, err := Load(); err != nil {
		t.Fatalf("unexpected err = %v", err)
	}
}

func mustDir(t *testing.T) string {
	t.Helper()
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// Saving over an existing scan leaves a valid, loadable file.
func TestOverwriteKeepsValidFile(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	if err := Save(sampleScan()); err != nil {
		t.Fatal(err)
	}
	second := sampleScan()
	second.Result.Score = 10
	second.Result.Level = score.LevelLow
	if err := Save(second); err != nil {
		t.Fatal(err)
	}
	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.Result.Score != 10 || got.Result.Level != score.LevelLow {
		t.Fatalf("overwrite not applied: %+v", got.Result)
	}
	// No stray temp files remain next to the scan.
	dir, _ := Dir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != fileName {
			t.Fatalf("unexpected leftover file %q", e.Name())
		}
	}
}
