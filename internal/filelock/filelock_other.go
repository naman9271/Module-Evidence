//go:build !darwin && !dragonfly && !freebsd && !illumos && !linux && !netbsd && !openbsd && !windows

package filelock

import (
	"errors"
	"os"
)

func lock(*os.File, bool, bool) error {
	return errors.New("file locking is not supported on this platform")
}

func unlock(*os.File) error {
	return nil
}
