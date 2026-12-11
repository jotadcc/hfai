package feeds

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	// NVDLockName is the flock file kept beside the nvd/ directory so clean
	// can delete nvd/ without unlinking the lock it holds.
	NVDLockName = "nvd.lock"
	// NVDUpdateLockName serializes updates and clean without blocking scans.
	NVDUpdateLockName = "nvd-update.lock"
	nvdCurrentName    = "current"
	nvdPreviousName   = "previous"
)

// ErrNVDUpdateInProgress identifies a concurrent NVD update or clean.
var ErrNVDUpdateInProgress = errors.New("NVD update already running")

type nvdUpdateLockedError struct{ path string }

func (e *nvdUpdateLockedError) Error() string {
	return fmt.Sprintf("Another hfai update is already running (lock %s). Wait for it to finish and try again.", e.path)
}
func (e *nvdUpdateLockedError) Unwrap() error { return ErrNVDUpdateInProgress }

// AcquireNVDUpdateLock takes the non-blocking update lock. Close the returned
// file to release it; the lock is also released automatically on process death.
func AcquireNVDUpdateLock(cacheRoot string) (*os.File, error) {
	if err := os.MkdirAll(cacheRoot, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(cacheRoot, NVDUpdateLockName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	ok, err := TryLockNVDExclusive(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !ok {
		_ = f.Close()
		return nil, &nvdUpdateLockedError{path: path}
	}
	return f, nil
}

// NVDLockPath returns the flock path beside nvd/ under the cache root.
func NVDLockPath(cacheRoot string) string {
	return filepath.Join(cacheRoot, NVDLockName)
}

// OpenNVDLock opens (and creates if needed) the NVD flock file beside nvd/.
func OpenNVDLock(cacheRoot string) (*os.File, error) {
	if err := os.MkdirAll(cacheRoot, 0o755); err != nil {
		return nil, err
	}
	return os.OpenFile(NVDLockPath(cacheRoot), os.O_CREATE|os.O_RDWR, 0o644)
}

// LockNVDShared takes a blocking shared lock, held while a scan reads a generation.
func LockNVDShared(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_SH)
}

// TryLockNVDExclusive takes a non-blocking exclusive lock for GC or clean.
// ok is false if the lock is already held (typically by a scan).
func TryLockNVDExclusive(f *os.File) (ok bool, err error) {
	e := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if e == nil {
		return true, nil
	}
	if e == syscall.EWOULDBLOCK || e == syscall.EAGAIN {
		return false, nil
	}
	return false, e
}

// UnlockNVD releases a flock held on f.
func UnlockNVD(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

func readPointer(root, name string) string {
	p := filepath.Join(root, name)
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	n := strings.TrimSpace(string(b))
	if filepath.Base(n) != n || !strings.HasPrefix(n, "gen-") {
		return ""
	}
	return n
}

func writePointer(root, name, value string) error {
	tmp := filepath.Join(root, "."+name+"-"+strconv.Itoa(os.Getpid()))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.WriteString(value + "\n")
	if err == nil {
		err = f.Sync()
	}
	_ = f.Close()
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err = os.Rename(tmp, filepath.Join(root, name)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(root)
}

func (c *Client) nvdKeepGens() map[string]bool {
	r := c.nvdCachePath()
	keep := map[string]bool{}
	if n := readPointer(r, nvdCurrentName); n != "" {
		keep[n] = true
	}
	if n := readPointer(r, nvdPreviousName); n != "" {
		keep[n] = true
	}
	return keep
}

func (c *Client) tryLockNVDExclusive() (*os.File, bool) {
	f, err := OpenNVDLock(c.cache.Root())
	if err != nil {
		return nil, false
	}
	ok, err := TryLockNVDExclusive(f)
	if err != nil || !ok {
		f.Close()
		return nil, false
	}
	return f, true
}

func (c *Client) lockNVDShared() (*os.File, error) {
	f, err := OpenNVDLock(c.cache.Root())
	if err != nil {
		return nil, err
	}
	if err = LockNVDShared(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
