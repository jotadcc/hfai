package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/feeds"
)

// seedCache builds a cache root with an nvd/ subdir and a couple of other feed
// dirs, returning the root. All contents are synthetic.
func seedCache(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(parts ...string) {
		p := filepath.Join(append([]string{root}, parts...)...)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, bytes.Repeat([]byte("x"), 1024), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("nvd", "nvdcve-2.0-2025.json.gz")
	write("nvd", "update-state.json")
	write("osv", "osv-all.tar.xz")
	write("kev", "known_exploited_vulnerabilities.json")
	return root
}

func useCleanRoot(t *testing.T, root string) {
	t.Helper()
	old := cacheConfig
	oldReader := stdinReader
	t.Cleanup(func() { cacheConfig, stdinReader = old, oldReader })
	cacheConfig = cache.Config{Root: root}
}

func TestCleanDefaultRemovesOnlyNVD(t *testing.T) {
	root := seedCache(t)
	useCleanRoot(t, root)
	var out, stderr bytes.Buffer
	if code := cleanCommand(&out, &stderr, false, true); code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(root, "nvd")); !os.IsNotExist(err) {
		t.Fatalf("nvd dir not removed: %v", err)
	}
	for _, keep := range []string{"osv", "kev"} {
		if _, err := os.Stat(filepath.Join(root, keep)); err != nil {
			t.Fatalf("%s should remain: %v", keep, err)
		}
	}
	if !strings.Contains(out.String(), "freed") || !strings.Contains(out.String(), "bytes") {
		t.Fatalf("missing freed-size report: %q", out.String())
	}
}

func TestCleanConfirmationPrompt(t *testing.T) {
	for _, tc := range []struct {
		name    string
		input   string
		removed bool
	}{
		{"yes", "y\n", true},
		{"no", "n\n", false},
		{"empty", "\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := seedCache(t)
			useCleanRoot(t, root)
			stdinReader = strings.NewReader(tc.input)
			var out, stderr bytes.Buffer
			if code := cleanCommand(&out, &stderr, false, false); code != 0 {
				t.Fatalf("code %d", code)
			}
			if !strings.Contains(stderr.String(), "Continue? [y/N]") {
				t.Fatalf("no confirmation prompt: %q", stderr.String())
			}
			_, err := os.Stat(filepath.Join(root, "nvd"))
			gone := os.IsNotExist(err)
			if gone != tc.removed {
				t.Fatalf("removed=%v, want %v (stderr %q, out %q)", gone, tc.removed, stderr.String(), out.String())
			}
		})
	}
}

func TestCleanAllRemovesWholeCache(t *testing.T) {
	root := seedCache(t)
	useCleanRoot(t, root)
	var out, stderr bytes.Buffer
	if code := cleanCommand(&out, &stderr, true, true); code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	for _, name := range []string{feeds.NVDLockName, feeds.NVDUpdateLockName} {
		if _, err := os.Stat(filepath.Join(root, name)); err != nil {
			t.Fatalf("lock %s missing: %v", name, err)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 2 {
		t.Fatalf("remaining entries: %v, %v", entries, err)
	}
}

func TestCleanNothingToDelete(t *testing.T) {
	root := t.TempDir() // no nvd/ subdir
	useCleanRoot(t, root)
	var out, stderr bytes.Buffer
	if code := cleanCommand(&out, &stderr, false, true); code != 0 {
		t.Fatalf("code %d", code)
	}
	if !strings.Contains(out.String(), "Nothing to delete") {
		t.Fatalf("unexpected output: %q", out.String())
	}
}

// A symlink inside the NVD cache pointing outside the cache root must not be
// followed: clean removes the link, never the external target.
func TestCleanDoesNotFollowSymlinkOutsideRoot(t *testing.T) {
	root := seedCache(t)
	useCleanRoot(t, root)
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("do not delete"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "nvd", "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	var out, stderr bytes.Buffer
	if code := cleanCommand(&out, &stderr, false, true); code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(root, "nvd")); !os.IsNotExist(err) {
		t.Fatalf("nvd dir not removed")
	}
	if _, err := os.Stat(secret); err != nil {
		t.Fatalf("external file was removed through the symlink: %v", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("external directory was removed through the symlink: %v", err)
	}
}

func TestCleanRejectsEscapeTarget(t *testing.T) {
	// withinRoot must reject a target outside the resolved root.
	root := filepath.Clean(t.TempDir())
	if withinRoot(root, filepath.Join(root, "..", "elsewhere")) {
		t.Fatal("withinRoot accepted a path outside the root")
	}
	if !withinRoot(root, filepath.Join(root, "nvd")) {
		t.Fatal("withinRoot rejected a path inside the root")
	}
	if !withinRoot(root, root) {
		t.Fatal("withinRoot rejected the root itself")
	}
}

func TestCleanRefusesSymlinkRoot(t *testing.T) {
	real := seedCache(t)
	parent := t.TempDir()
	link := filepath.Join(parent, "cache-link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	useCleanRoot(t, link)
	var out, stderr bytes.Buffer
	if code := cleanCommand(&out, &stderr, false, true); code != 4 {
		t.Fatalf("code %d, want 4; out %q stderr %q", code, out.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "symlink") {
		t.Fatalf("expected symlink refusal: %q", stderr.String())
	}
	if _, err := os.Stat(filepath.Join(real, "nvd")); err != nil {
		t.Fatalf("nvd under the symlink target was deleted: %v", err)
	}
}

func TestCleanRefusesSymlinkAncestor(t *testing.T) {
	real := seedCache(t)
	parent := t.TempDir()
	link := filepath.Join(parent, "xdg-cache")
	if err := os.Symlink(filepath.Dir(real), link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	// cache root is <symlink-parent>/<basename(real)>, so an ancestor is a symlink.
	rooted := filepath.Join(link, filepath.Base(real))
	useCleanRoot(t, rooted)
	var out, stderr bytes.Buffer
	if code := cleanCommand(&out, &stderr, false, true); code != 4 {
		t.Fatalf("code %d, want 4; out %q stderr %q", code, out.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "symlink") {
		t.Fatalf("expected ancestor symlink refusal: %q", stderr.String())
	}
	if _, err := os.Stat(filepath.Join(real, "nvd")); err != nil {
		t.Fatalf("nvd under the symlink target was deleted: %v", err)
	}
}

func seedGenerationCache(t *testing.T) string {
	t.Helper()
	root := seedCache(t)
	nvd := filepath.Join(root, "nvd")
	for _, gen := range []string{"gen-current", "gen-previous"} {
		d := filepath.Join(nvd, gen)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "manifest.json"), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(nvd, "staging-old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nvd, "current"), []byte("gen-current\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nvd, "previous"), []byte("gen-previous\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func holdNVDShared(t *testing.T, root string) *os.File {
	t.Helper()
	f, err := feeds.OpenNVDLock(root)
	if err != nil {
		t.Fatal(err)
	}
	if err = feeds.LockNVDShared(f); err != nil {
		f.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = feeds.UnlockNVD(f); _ = f.Close() })
	return f
}

func TestCleanRefusesWhenScanHoldsLock(t *testing.T) {
	for _, tc := range []struct {
		name string
		all  bool
		yes  bool
	}{
		{"default", false, false},
		{"yes", false, true},
		{"all-yes", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := seedGenerationCache(t)
			useCleanRoot(t, root)
			holdNVDShared(t, root)
			var out, stderr bytes.Buffer
			if code := cleanCommand(&out, &stderr, tc.all, tc.yes); code != 4 {
				t.Fatalf("code %d, want 4; out %q stderr %q", code, out.String(), stderr.String())
			}
			if !strings.Contains(stderr.String(), "in use") {
				t.Fatalf("expected in-use warning: %q", stderr.String())
			}
			if _, err := os.Stat(filepath.Join(root, "nvd", "gen-current")); err != nil {
				t.Fatalf("current generation was deleted: %v", err)
			}
			if _, err := os.Stat(filepath.Join(root, "osv")); err != nil {
				t.Fatalf("osv was deleted: %v", err)
			}
		})
	}
}

func TestCleanRemovesNVDButLeavesLock(t *testing.T) {
	root := seedGenerationCache(t)
	useCleanRoot(t, root)
	var out, stderr bytes.Buffer
	if code := cleanCommand(&out, &stderr, false, true); code != 0 {
		t.Fatalf("code %d, stderr %q out %q", code, stderr.String(), out.String())
	}
	if _, err := os.Stat(filepath.Join(root, "nvd")); !os.IsNotExist(err) {
		t.Fatalf("nvd dir not removed: %v", err)
	}
	if _, err := os.Stat(feeds.NVDLockPath(root)); err != nil {
		t.Fatalf("nvd.lock beside nvd/ should remain: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "osv")); err != nil {
		t.Fatalf("osv should remain on default clean: %v", err)
	}
}

func TestCleanAllTakesLockThenRemovesRoot(t *testing.T) {
	root := seedGenerationCache(t)
	useCleanRoot(t, root)
	var out, stderr bytes.Buffer
	if code := cleanCommand(&out, &stderr, true, true); code != 0 {
		t.Fatalf("code %d, stderr %q out %q", code, stderr.String(), out.String())
	}
	for _, name := range []string{feeds.NVDLockName, feeds.NVDUpdateLockName} {
		if _, err := os.Stat(filepath.Join(root, name)); err != nil {
			t.Fatalf("lock %s missing: %v", name, err)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 2 {
		t.Fatalf("remaining entries: %v, %v", entries, err)
	}
}

func TestCleanAndUpdateRefuseUpdateLock(t *testing.T) {
	root := seedCache(t)
	useCleanRoot(t, root)
	lock, err := feeds.AcquireNVDUpdateLock(root)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	for _, all := range []bool{false, true} {
		var out, stderr bytes.Buffer
		if code := cleanCommand(&out, &stderr, all, true); code != 4 || !strings.Contains(stderr.String(), "in use by another hfai update or clean; nothing was deleted") {
			t.Fatalf("clean code %d: %s", code, stderr.String())
		}
	}
	var out, stderr bytes.Buffer
	if code := updateCommand(&out, &stderr, false); code != 1 || !strings.Contains(stderr.String(), "Another hfai update is already running") {
		t.Fatalf("update code %d: %s", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(root, "nvd")); err != nil {
		t.Fatal(err)
	}
}

func TestCleanEmptyCacheCreatesNothing(t *testing.T) {
	for _, all := range []bool{false, true} {
		for _, exists := range []bool{false, true} {
			t.Run(fmt.Sprintf("all=%v/exists=%v", all, exists), func(t *testing.T) {
				root := filepath.Join(t.TempDir(), "cache")
				if exists {
					if err := os.Mkdir(root, 0755); err != nil {
						t.Fatal(err)
					}
				}
				useCleanRoot(t, root)
				var out, stderr bytes.Buffer
				if code := cleanCommand(&out, &stderr, all, true); code != 0 || !strings.Contains(out.String(), "Nothing to delete:") {
					t.Fatalf("code %d, out %q, stderr %q", code, out.String(), stderr.String())
				}
				entries, err := os.ReadDir(root)
				if exists && (err != nil || len(entries) != 0) {
					t.Fatalf("entries %v, error %v", entries, err)
				}
				if !exists && !os.IsNotExist(err) {
					t.Fatalf("cache created: %v", err)
				}
			})
		}
	}
}

func TestCleanUpdateLockFailure(t *testing.T) {
	root := seedCache(t)
	useCleanRoot(t, root)
	if err := os.Mkdir(filepath.Join(root, feeds.NVDUpdateLockName), 0755); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	if code := cleanCommand(&out, &stderr, true, true); code != 4 || !strings.Contains(stderr.String(), "cannot acquire the update lock:") || strings.Contains(stderr.String(), "in use") {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	out.Reset()
	stderr.Reset()
	if code := updateCommand(&out, &stderr, false); code != 1 || strings.Contains(stderr.String(), "already running") || !strings.Contains(stderr.String(), feeds.NVDUpdateLockName) {
		t.Fatalf("update code %d, stderr %q", code, stderr.String())
	}
}

func TestCleanDefaultUnreadableRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	for _, present := range []bool{false, true} {
		t.Run(fmt.Sprintf("nvd-present-%t", present), func(t *testing.T) {
			root := t.TempDir()
			if present {
				if err := os.Mkdir(filepath.Join(root, "nvd"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			useCleanRoot(t, root)
			if err := os.Chmod(root, 0o300); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(root, 0o700) })
			var out, stderr bytes.Buffer
			if code := cleanCommand(&out, &stderr, false, true); code != 0 {
				t.Fatalf("code %d, stderr %q", code, stderr.String())
			}
			if present {
				if _, err := os.Lstat(filepath.Join(root, "nvd")); !os.IsNotExist(err) {
					t.Fatalf("nvd not removed: %v", err)
				}
			} else {
				if !strings.Contains(out.String(), "Nothing to delete") {
					t.Fatalf("unexpected output: %q", out.String())
				}
				for _, name := range []string{feeds.NVDLockName, feeds.NVDUpdateLockName} {
					if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
						t.Fatalf("lock %s created: %v", name, err)
					}
				}
			}
		})
	}
}

func TestCleanOnlyPreservedLocks(t *testing.T) {
	for _, all := range []bool{false, true} {
		t.Run(fmt.Sprintf("all-%t", all), func(t *testing.T) {
			root := t.TempDir()
			for _, name := range []string{feeds.NVDLockName, feeds.NVDUpdateLockName} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(name), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			useCleanRoot(t, root)
			var out, stderr bytes.Buffer
			if code := cleanCommand(&out, &stderr, all, true); code != 0 || !strings.Contains(out.String(), "Nothing to delete") {
				t.Fatalf("code %d, out %q, stderr %q", code, out.String(), stderr.String())
			}
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 2 {
				t.Fatalf("entries %v, error %v", entries, err)
			}
			for _, name := range []string{feeds.NVDLockName, feeds.NVDUpdateLockName} {
				data, err := os.ReadFile(filepath.Join(root, name))
				if err != nil || string(data) != name {
					t.Fatalf("lock %s changed: %q, %v", name, data, err)
				}
			}
		})
	}
}
