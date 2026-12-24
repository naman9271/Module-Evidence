package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestRetryOnlyRepeatsTransientErrors(t *testing.T) {
	busy, broken := errors.New("busy"), errors.New("broken")
	transient := func(err error) bool { return errors.Is(err, busy) }
	for _, c := range []struct {
		results []error
		want    error
	}{{[]error{nil}, nil}, {[]error{busy, busy, nil}, nil}, {[]error{busy, broken}, broken}, {[]error{broken}, broken}} {
		calls := 0
		err := retry(transient, func() error { calls++; return c.results[calls-1] })
		if !errors.Is(err, c.want) || calls != len(c.results) {
			t.Errorf("%v: %v after %d calls", c.results, err, calls)
		}
	}
}

func TestReplaceWhileOthersRead(t *testing.T) {
	target := filepath.Join(t.TempDir(), "file")
	if err := Write(target, []byte("0"), false); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				if err := Write(target, []byte("1"), true); err != nil {
					t.Error(err)
				}
			}
		})
		wg.Go(func() {
			for range 20 {
				if data, err := ReadFile(target); err != nil && !errors.Is(err, os.ErrNotExist) || err == nil && len(data) != 1 {
					t.Errorf("%q %v", data, err)
				}
			}
		})
	}
	wg.Wait()
}
