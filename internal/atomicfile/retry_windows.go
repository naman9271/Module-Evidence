package atomicfile

import (
	"errors"
	"syscall"
)

const sharingViolation = syscall.Errno(32)

func inUse(err error) bool {
	return errors.Is(err, syscall.ERROR_ACCESS_DENIED) || errors.Is(err, sharingViolation)
}
