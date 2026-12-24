package atomicfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type File struct {
	*os.File
	target    string
	overwrite bool
	done      bool
}

func Create(target string, overwrite bool) (*File, error) {
	if info, err := os.Lstat(target); err == nil {
		if !overwrite {
			return nil, fmt.Errorf("%w: %s (use --force to replace it)", os.ErrExist, target)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file and will not be replaced", target)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.CreateTemp(filepath.Dir(target), ".tmp-*")
	if err != nil {
		return nil, err
	}
	return &File{File: f, target: target, overwrite: overwrite}, nil
}

func (f *File) Abort() {
	if f.done {
		return
	}
	f.done = true
	f.Close()
	os.Remove(f.Name())
}

func (f *File) Commit() error {
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Chmod(0o644); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if !f.overwrite {
		if err := os.Link(f.Name(), f.target); err == nil {
			f.done = true
			return os.Remove(f.Name())
		} else if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s", os.ErrExist, f.target)
		}
	}
	if err := os.Rename(f.Name(), f.target); err != nil {
		return err
	}
	f.done = true
	return nil
}

func Write(target string, data []byte, overwrite bool) error {
	f, err := Create(target, overwrite)
	if err != nil {
		return err
	}
	defer f.Abort()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Commit()
}
