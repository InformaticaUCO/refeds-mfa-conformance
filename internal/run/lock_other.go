//go:build !unix || solaris || aix

package run

import (
	"errors"
	"os"
)

func lock(*os.File) error { return errors.ErrUnsupported }
