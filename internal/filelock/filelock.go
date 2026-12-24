package filelock

import (
	"os"
	"path/filepath"
)

func Exclusive(path string) (release func(), err error) {
	return acquire(path, true, true)
}

func Shared(path string) (release func(), err error) {
	return acquire(path, false, true)
}

func TryExclusive(path string) (release func(), err error) {
	return acquire(path, true, false)
}

func acquire(path string, exclusive, wait bool) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lock(f, exclusive, wait); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		_ = unlock(f)
		_ = f.Close()
	}, nil
}
