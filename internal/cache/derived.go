package cache

import (
	"io"
	"os"
	"path/filepath"
)

// ReadDerived opens a derived cache entry for streaming validation.
func (c *Cache) ReadDerived(source, name string) (io.ReadCloser, error) {
	return os.Open(filepath.Join(c.cfg.Root, source, name))
}

// WriteDerived replaces a derived entry only after its complete contents are written.
func (c *Cache) WriteDerived(source, name string, write func(io.Writer) error) error {
	dir := filepath.Join(c.cfg.Root, source)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = write(f); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}

// RemoveDerived deletes a derived cache entry. A missing entry is not an error.
func (c *Cache) RemoveDerived(source, name string) error {
	err := os.Remove(filepath.Join(c.cfg.Root, source, name))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
