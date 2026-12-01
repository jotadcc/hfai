package main

import (
	"bufio"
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
// feed cache. It never deletes anything outside the resolved cache root, never
// follows a symlink out of it, reports the freed space, and asks for
// confirmation unless --yes is given.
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

	size, present, err := treeSize(target)
	if err != nil {
		fmt.Fprintf(stderr, "clean: %v\n", err)
		return 4
	}
	if !present {
		fmt.Fprintf(stdout, "Nothing to delete: %s is not present (%s).\n", desc, target)
		return 0
	}

	nvdDir := filepath.Join(root, "nvd")
	exclusive := true
	if _, err := os.Lstat(nvdDir); err == nil {
		f, err := feeds.OpenNVDLock(nvdDir)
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
			exclusive = false
			if !yes {
				fmt.Fprintf(stderr, "clean: the NVD database is in use by a scan; nothing was deleted. Retry later, or pass --yes to delete unused files while leaving the generation in use.\n")
				return 4
			}
		} else {
			defer func() { _ = feeds.UnlockNVD(f); _ = f.Close() }()
		}
	}

	if !yes {
		fmt.Fprintf(stderr, "This will delete %s at %s (%s, %d bytes).\nContinue? [y/N]: ", desc, target, humanSize(size), size)
		line, _ := bufio.NewReader(stdinReader).ReadString('\n')
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans != "y" && ans != "yes" {
			fmt.Fprintln(stdout, "Aborted; nothing was deleted.")
			return 0
		}
	}

	if exclusive {
		if err := removeTree(root, target); err != nil {
			fmt.Fprintf(stderr, "clean: %v\n", err)
			return 4
		}
		fmt.Fprintf(stdout, "Deleted %s at %s; freed %s (%d bytes).\n", desc, target, humanSize(size), size)
		return 0
	}
	freed, err := cleanKeepingNVDInUse(root, all)
	if err != nil {
		fmt.Fprintf(stderr, "clean: %v\n", err)
		return 4
	}
	fmt.Fprintf(stdout, "Deleted unused files; left the NVD generation in use at %s; freed %s (%d bytes).\n", nvdDir, humanSize(freed), freed)
	return 0
}

func cleanKeepingNVDInUse(root string, all bool) (int64, error) {
	nvd := filepath.Join(root, "nvd")
	var freed int64
	if all {
		es, err := os.ReadDir(root)
		if err != nil {
			return 0, err
		}
		for _, e := range es {
			if e.Name() == "nvd" {
				continue
			}
			p := filepath.Join(root, e.Name())
			sz, _, _ := treeSize(p)
			if err := removeTree(root, p); err != nil {
				return freed, err
			}
			freed += sz
		}
	}
	keep := feeds.NVDProtectedNames(nvd)
	es, err := os.ReadDir(nvd)
	if err != nil {
		if os.IsNotExist(err) {
			return freed, nil
		}
		return freed, err
	}
	for _, e := range es {
		if keep[e.Name()] {
			continue
		}
		p := filepath.Join(nvd, e.Name())
		sz, _, _ := treeSize(p)
		if err := removeTree(root, p); err != nil {
			return freed, err
		}
		freed += sz
	}
	return freed, nil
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
