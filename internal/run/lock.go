package run

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// ErrLocked means that another process uses the saved reports.
var ErrLocked = errors.New("another suite is using them, and each would overwrite the reports of the other")

// Lock reserves the saved reports in dir until unlock or the end of the process, however it ends. ErrLocked is the only error that
// forbids to go on: any other says why there may be no lock. It makes no file.
func Lock(dir string) (unlock func(), err error) {
	var locked []*os.File
	unlock = func() {
		for _, f := range locked {
			_ = f.Close()
		}
	}
	for _, d := range []string{filepath.Dir(dir), dir} { // its parent too, because dir need not exist yet
		f, e := os.Open(d) //nolint:gosec // directory of the operator
		if errors.Is(e, fs.ErrNotExist) {
			continue
		}
		if e == nil {
			locked = append(locked, f)
			e = lock(f)
		}
		if errors.Is(e, ErrLocked) {
			unlock()
			return nil, fmt.Errorf("saved reports in %s: %w", dir, ErrLocked)
		}
		if e != nil {
			err = errors.Join(err, fmt.Errorf("%s: %w", d, e))
		}
	}
	return unlock, err
}
