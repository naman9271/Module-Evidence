package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/naman9271/Module-Evidence/internal/jsonx"
)

func open(t testing.TB, quota int64) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "cache"), quota)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func put(t testing.TB, s *Store, text string) string {
	t.Helper()
	d, err := s.Put([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestPutAndRead(t *testing.T) {
	s := open(t, DefaultQuota)
	d := put(t, s, "hello")
	if d != jsonx.Digest([]byte("hello")) || put(t, s, "hello") != d {
		t.Error("digest is wrong")
	}
	if data, err := s.Read(d); err != nil || string(data) != "hello" {
		t.Errorf("%q %v", data, err)
	}
	u, err := s.Usage()
	if err != nil || u.Blobs != 1 || u.BlobBytes != 5 || u.Unreferenced != 1 {
		t.Errorf("%+v %v", u, err)
	}
	for _, bad := range []string{"", "sha256:xyz", "sha256:../../etc/passwd", "md5:" + strings.Repeat("a", 64)} {
		if _, err := s.Path(bad); !errors.Is(err, ErrDigest) {
			t.Errorf("Path(%q) = %v", bad, err)
		}
	}
}

func TestPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not enforced on Windows")
	}
	s := open(t, DefaultQuota)
	p, err := s.Path(put(t, s, "secret"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{s.Dir(), p} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s has mode %v, %v", path, info.Mode(), err)
		}
	}
}

func TestTamperedBlobIsNotReturned(t *testing.T) {
	s := open(t, DefaultQuota)
	d := put(t, s, "hello")
	p, err := s.Path(d)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(p, 0o600)
	if err := os.WriteFile(p, []byte("jello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Read(d); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Read = %v, want ErrCorrupt", err)
	}
	if put(t, s, "hello") != d {
		t.Fatal("digest changed")
	}
	if data, err := s.Read(d); err != nil || string(data) != "hello" {
		t.Errorf("a corrupt entry was not replaced: %q %v", data, err)
	}
}

func TestCommitChecksTheDigest(t *testing.T) {
	s := open(t, DefaultQuota)
	f, err := s.Temp()
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(f, "content")
	f.Close()
	if err := s.Commit(f.Name(), jsonx.Digest([]byte("other"))); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Commit = %v, want ErrCorrupt", err)
	}
	if u, _ := s.Usage(); u.Blobs != 0 {
		t.Error("a wrong file was stored")
	}
}

func TestQuota(t *testing.T) {
	s := open(t, 1<<20)
	put(t, s, strings.Repeat("a", 700<<10))
	if _, err := s.Put([]byte(strings.Repeat("b", 700<<10))); !errors.Is(err, ErrQuota) {
		t.Errorf("Put = %v, want ErrQuota", err)
	}
	put(t, s, "small")
}

func TestT37ConcurrentWriters(t *testing.T) {
	s := open(t, DefaultQuota)
	other, err := Open(s.Dir(), DefaultQuota)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	var wg sync.WaitGroup
	for n := range 40 {
		wg.Go(func() {
			target := s
			if n%2 == 1 {
				target = other
			}
			text := fmt.Sprintf("blob %d", n%5)
			d, err := target.Put([]byte(text))
			if err != nil {
				t.Error(err)
				return
			}
			if data, err := target.Read(d); err != nil || string(data) != text {
				t.Errorf("%q %v", data, err)
			}
			if err := target.PutIndex("key", map[string]string{"digest": d}); err != nil {
				t.Error(err)
			}
			var entry map[string]string
			if !target.Index("key", &entry) || entry["digest"] == "" {
				t.Error("index entry is unreadable")
			}
		})
	}
	wg.Wait()
	if u, err := s.Usage(); err != nil || u.Blobs != 5 {
		t.Errorf("%+v %v", u, err)
	}
	if entries, _ := os.ReadDir(filepath.Join(s.Dir(), "tmp")); len(entries) != 0 {
		t.Errorf("%d temporary files left", len(entries))
	}
}

func TestT53GarbageCollection(t *testing.T) {
	s := open(t, DefaultQuota)
	pinned, referenced, loose := put(t, s, "pinned"), put(t, s, "referenced"), put(t, s, "loose")
	if _, err := s.PutManifest(fmt.Appendf(nil, `{"artifact":%q}`, referenced)); err != nil {
		t.Fatal(err)
	}
	name := jsonx.Digest([]byte("bundle"))
	if err := s.Pin(name, []string{pinned}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutIndex("loose", map[string]string{"digest": loose}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	dry, err := s.GC(GCOptions{Now: now, TempFileAge: time.Hour})
	if err != nil || dry.Applied || !slices.Equal(dry.Blobs, []string{loose}) || dry.IndexFiles != 1 {
		t.Fatalf("%+v %v", dry, err)
	}
	if _, err := s.Read(loose); err != nil {
		t.Fatalf("the dry run removed a file: %v", err)
	}
	done, err := s.GC(GCOptions{Apply: true, Now: now, TempFileAge: time.Hour})
	if err != nil || !slices.Equal(done.Blobs, dry.Blobs) || done.FreedBytes != dry.FreedBytes || done.IndexFiles != dry.IndexFiles {
		t.Fatalf("the dry run said %+v, the real run did %+v, %v", dry, done, err)
	}
	for d, keep := range map[string]bool{pinned: true, referenced: true, loose: false} {
		if _, err := s.Read(d); (err == nil) != keep {
			t.Errorf("%s: %v, want kept = %v", d, err, keep)
		}
	}
	old, err := s.GC(GCOptions{Apply: true, Now: now.Add(48 * time.Hour), ManifestAge: time.Hour})
	if err != nil || len(old.Manifests) != 1 || !slices.Equal(old.Blobs, []string{referenced}) {
		t.Fatalf("%+v %v", old, err)
	}
	if _, err := s.Read(pinned); err != nil {
		t.Errorf("pinned file is gone: %v", err)
	}
	if err := s.Unpin(name); err != nil {
		t.Fatal(err)
	}
	if last, err := s.GC(GCOptions{Apply: true, Now: now}); err != nil || !slices.Equal(last.Blobs, []string{pinned}) {
		t.Errorf("%+v %v", last, err)
	}
}

func TestT53GarbageCollectionWaitsForReaders(t *testing.T) {
	s := open(t, DefaultQuota)
	other, err := Open(s.Dir(), DefaultQuota)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.GC(GCOptions{Apply: true, Now: time.Now()}); !errors.Is(err, ErrBusy) {
		t.Errorf("GC = %v while another process reads, want ErrBusy", err)
	}
	if _, err := s.GC(GCOptions{Now: time.Now()}); err != nil {
		t.Errorf("dry run failed: %v", err)
	}
	other.Close()
	if _, err := s.GC(GCOptions{Apply: true, Now: time.Now()}); err != nil {
		t.Errorf("GC after the reader left: %v", err)
	}
}

func TestT53GarbageCollectionIgnoresForeignFiles(t *testing.T) {
	s := open(t, DefaultQuota)
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(s.Dir(), "blobs", "sha256", "notes.txt")
	if err := os.WriteFile(foreign, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	name := strings.Repeat("ab", 32)
	link := filepath.Join(s.Dir(), "blobs", "sha256", "ab", name)
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("symbolic links are not available")
	}
	if _, err := s.GC(GCOptions{Apply: true, Now: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{outside, foreign} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was removed", p)
		}
	}
	if _, err := s.Path("sha256:" + name); err == nil {
		t.Error("a symbolic link is accepted as a stored file")
	}
}

func TestT53GarbageCollectionStaysInsideTheCache(t *testing.T) {
	old := time.Now().Add(-48 * time.Hour)
	for _, sub := range []string{"tmp", "index", "pins", "manifests", "blobs"} {
		dir := filepath.Join(t.TempDir(), "cache")
		s, err := Open(dir, DefaultQuota)
		if err != nil {
			t.Fatal(err)
		}
		outside := t.TempDir()
		foreign := filepath.Join(outside, tempPrefix+"thesis.txt")
		if err := os.WriteFile(foreign, []byte("mine"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(foreign, old, old); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(dir, sub), filepath.Join(dir, "moved")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(dir, sub)); err != nil {
			t.Skip("symbolic links are not available")
		}
		if _, err := s.GC(GCOptions{Apply: true, Now: time.Now(), TempFileAge: time.Hour, ManifestAge: time.Hour}); !errors.Is(err, ErrNotStore) {
			t.Errorf("%s: GC = %v, want ErrNotStore", sub, err)
		}
		if _, err := OpenExisting(dir, DefaultQuota); !errors.Is(err, ErrNotStore) {
			t.Errorf("%s: OpenExisting = %v, want ErrNotStore", sub, err)
		}
		if _, err := os.Stat(foreign); err != nil {
			t.Errorf("%s: a file outside the cache was removed", sub)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestT37ConcurrentFirstUse(t *testing.T) {
	for range 100 {
		dir := filepath.Join(t.TempDir(), "cache")
		errs := make(chan error, 4)
		for range cap(errs) {
			go func() {
				s, err := Open(dir, DefaultQuota)
				if err == nil {
					err = s.Close()
				}
				errs <- err
			}()
		}
		for range cap(errs) {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestOpenRefusesForeignDirectories(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "important.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, DefaultQuota); !errors.Is(err, ErrNotStore) {
		t.Errorf("Open = %v, want ErrNotStore", err)
	}
	if _, err := OpenExisting(filepath.Join(dir, "absent"), DefaultQuota); !errors.Is(err, ErrNotStore) {
		t.Errorf("OpenExisting = %v, want ErrNotStore", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "absent")); err == nil {
		t.Error("OpenExisting created a directory")
	}
}

func TestTemporaryStoreRemovesItself(t *testing.T) {
	s, err := OpenTemporary()
	if err != nil {
		t.Fatal(err)
	}
	put(t, s, "x")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.Dir()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("directory still exists: %v", err)
	}
}

func TestManifestIsVerified(t *testing.T) {
	s := open(t, DefaultQuota)
	d, err := s.PutManifest([]byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if data, err := s.Manifest(d); err != nil || string(data) != `{"a":1}` {
		t.Errorf("%q %v", data, err)
	}
	p := filepath.Join(s.Dir(), "manifests", strings.TrimPrefix(d, "sha256:")+".json")
	if err := os.WriteFile(p, []byte(`{"a":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Manifest(d); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Manifest = %v, want ErrCorrupt", err)
	}
}
