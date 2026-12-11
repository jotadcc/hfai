package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/feeds"
)

// cleanRoot resolves the same cache root a Cache would use, honoring a test
// override (cacheConfig.Root) and otherwise the XDG default.
func cleanRoot() (string, error) {
	if cacheConfig.Root != "" {
		return cacheConfig.Root, nil
	}
	return cache.DefaultRoot()
}

// cleanCommand implements `hfai clean`: by default it deletes only the NVD cache
// subdirectory (the large knowledge base); with --all it deletes the whole HFAI
// feed cache. It takes an exclusive flock on nvd.lock first; if a scan holds
// that lock it warns and exits with an error, even when --yes is given.
// --yes only skips the confirmation prompt. It never deletes anything outside
// the resolved cache root, never follows a symlink out of it, and reports the
// freed space.
func cleanCommand(stdout, stderr io.Writer, all, yes bool) int {
	root, err := cleanRoot()
	if err != nil {
		fmt.Fprintf(stderr, "clean: %v\n", err)
		return 4
	}
	root = filepath.Clean(root)
	if err := refuseSymlinkRoot(root); err != nil {
		fmt.Fprintf(stderr, "clean: %v\n", err)
		return 4
	}

	target, desc := filepath.Join(root, "nvd"), "the local NVD database"
	if all {
		target, desc = root, "the entire HFAI feed cache"
	}
	if !withinRoot(root, target) {
		fmt.Fprintf(stderr, "clean: refusing to delete %s outside the cache root %s\n", target, root)
		return 4
	}
	_, err = os.Lstat(target)
	absent := os.IsNotExist(err)
	if all && err == nil {
		entries, readErr := os.ReadDir(root)
		if readErr == nil {
			absent = true
			for _, entry := range entries {
				if entry.Name() != feeds.NVDLockName && entry.Name() != feeds.NVDUpdateLockName {
					absent = false
					break
				}
			}
		}
	}
	if absent {
		fmt.Fprintf(stdout, "Nothing to delete: %s is not present (%s).\n", desc, target)
		return 0
	}

	updateLock, err := feeds.AcquireNVDUpdateLock(root)
	if err != nil {
		if errors.Is(err, feeds.ErrNVDUpdateInProgress) {
			fmt.Fprintln(stderr, "clean: the cache is in use by another hfai update or clean; nothing was deleted. Retry later.")
		} else {
			fmt.Fprintf(stderr, "clean: cannot acquire the update lock: %v\n", err)
		}
		return 4
	}
	defer updateLock.Close()

	size, present, err := treeSize(target)
	if err != nil {
		fmt.Fprintf(stderr, "clean: %v\n", err)
		return 4
	}
	if !present {
		fmt.Fprintf(stdout, "Nothing to delete: %s is not present (%s).\n", desc, target)
		return 0
	}

	f, err := feeds.OpenNVDLock(root)
	if err != nil {
		fmt.Fprintf(stderr, "clean: %v\n", err)
		return 4
	}
	ok, err := feeds.TryLockNVDExclusive(f)
	if err != nil {
		_ = f.Close()
		fmt.Fprintf(stderr, "clean: %v\n", err)
		return 4
	}
	if !ok {
		_ = f.Close()
		fmt.Fprintf(stderr, "clean: the NVD database is in use by a scan; nothing was deleted. Retry later.\n")
		return 4
	}
	defer func() {
		_ = feeds.UnlockNVD(f)
		_ = f.Close()
	}()

	if !yes {
		fmt.Fprintf(stderr, "This will delete %s at %s (%s, %d bytes).\nContinue? [y/N]: ", desc, target, humanSize(size), size)
		line, _ := bufio.NewReader(stdinReader).ReadString('\n')
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans != "y" && ans != "yes" {
			fmt.Fprintln(stdout, "Aborted; nothing was deleted.")
			return 0
		}
	}

	if all {
		if err := removeAllExcept(root, feeds.NVDLockName, feeds.NVDUpdateLockName); err != nil {
			fmt.Fprintf(stderr, "clean: %v\n", err)
			return 4
		}
	} else if err := removeTree(root, target); err != nil {
		fmt.Fprintf(stderr, "clean: %v\n", err)
		return 4
	}
	fmt.Fprintf(stdout, "Deleted %s at %s; freed %s (%d bytes).\n", desc, target, humanSize(size), size)
	return 0
}

// removeAllExcept keeps the lock files so their inodes remain stable.
func removeAllExcept(root string, names ...string) error {
	es, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, e := range es {
		keep := false
		for _, name := range names {
			if e.Name() == name {
				keep = true
				break
			}
		}
		if keep {
			continue
		}
		if err := removeTree(root, filepath.Join(root, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// refuseSymlinkRoot rejects a cache root if any path component is a symlink, so
// clean never follows an intermediate link (including a symlinked parent such
// as XDG_CACHE_HOME) and deletes a directory outside the configured path.
func refuseSymlinkRoot(root string) error {
	root = filepath.Clean(root)
	var acc string
	if filepath.IsAbs(root) {
		acc = string(filepath.Separator)
	}
	for _, part := range strings.Split(root, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		if acc == "" {
			acc = part
		} else {
			acc = filepath.Join(acc, part)
		}
		fi, err := os.Lstat(acc)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("cache path %s is a symlink; refusing to delete through it", acc)
		}
	}
	return nil
}

// withinRoot reports whether path is root itself or a descendant of it, using a
// cleaned relative path so a "../" escape is rejected.
func withinRoot(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// treeSize sums the regular-file bytes under path without following symlinks, so
// the reported freed size never counts data outside the cache root. present is
// false when path does not exist.
func treeSize(path string) (int64, bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, false, nil
		}
		return 0, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return 0, true, nil // a symlink is removed as a link; its target is not counted
	}
	if !info.IsDir() {
		return info.Size(), true, nil
	}
	var total int64
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // never follow a symlink out of the tree
		}
		if d.IsDir() {
			return nil
		}
		fi, e := d.Info()
		if e != nil {
			return e
		}
		total += fi.Size()
		return nil
	})
	return total, true, err
}

// removeTree deletes target after confirming it is within root. os.RemoveAll
// never follows symlinks — a symlink entry is unlinked, not descended into — so
// a link pointing outside the cache root is removed as a link while its target
// stays untouched.
func removeTree(root, target string) error {
	if !withinRoot(root, target) {
		return fmt.Errorf("refusing to delete %s outside the cache root %s", target, root)
	}
	return os.RemoveAll(target)
}

// humanSize renders a byte count in binary units for the clean summary.
func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
