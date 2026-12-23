// Package atomicfile replaces files at once, so that there is always a whole one.
package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
)

// Write replaces the file. Only its owner can read it. The directory has to exist.
func Write(path string, b []byte) (err error) {
	dir := filepath.Dir(path)
	t, err := os.CreateTemp(dir, ".*.tmp") // with mode 0600
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(t.Name())
		}
	}()
	_, err = t.Write(b)
	if err == nil {
		err = t.Sync()
	}
	if err := errors.Join(err, t.Close()); err != nil {
		return err
	}
	if err := os.Rename(t.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil { //nolint:gosec // directory of the operator
		_ = d.Sync() // not every system can, and the change is already in place
		_ = d.Close()
	}
	return nil
}
