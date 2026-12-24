package atomicfile

import (
	"os"
	"time"
)

const patience = 2 * time.Second

func retry(transient func(error) bool, attempt func() error) error {
	deadline := time.Now().Add(patience)
	for wait := time.Millisecond; ; wait = min(2*wait, 50*time.Millisecond) {
		err := attempt()
		if err == nil || !transient(err) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(wait)
	}
}

func Rename(from, to string) error {
	return retry(inUse, func() error { return os.Rename(from, to) })
}

func Open(path string) (f *os.File, err error) {
	err = retry(inUse, func() error {
		f, err = os.Open(path)
		return err
	})
	return f, err
}

func ReadFile(path string) (data []byte, err error) {
	err = retry(inUse, func() error {
		data, err = os.ReadFile(path)
		return err
	})
	return data, err
}
