package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/naman9271/Module-Evidence/internal/atomicfile"
	"github.com/naman9271/Module-Evidence/internal/filelock"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
)

const (
	markerName = "MODULEEVIDENCE_CACHE"
	tempPrefix = "fetch-"
	markerText = "This directory is managed by moduleevidence. Use its cache commands to inspect or clean it.\n"

	DefaultQuota = 2 << 30
)

var (
	ErrCorrupt  = errors.New("stored content does not match its digest")
	ErrQuota    = errors.New("cache quota exceeded")
	ErrNotStore = errors.New("directory is not a moduleevidence cache")
	ErrDigest   = errors.New("invalid sha256 digest")
)

var subdirectories = []string{"blobs/sha256", "manifests", "index", "pins", "tmp", "locks", "sumdb"}

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

type Store struct {
	dir       string
	quota     int64
	ephemeral bool
	release   func()

	mu    sync.Mutex
	used  int64
	keyed map[string]*sync.Mutex
}

func DefaultDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "moduleevidence"), nil
}

func Open(dir string, quota int64) (*Store, error) {
	s, err := prepare(dir, quota)
	if err != nil {
		return nil, err
	}
	s.release, err = filelock.Shared(s.path("locks", "store.lock"))
	if err != nil {
		return nil, err
	}
	s.used, err = s.size("blobs")
	if err != nil {
		s.release()
		return nil, err
	}
	return s, nil
}

func OpenTemporary() (*Store, error) {
	dir, err := os.MkdirTemp("", "moduleevidence-*")
	if err != nil {
		return nil, err
	}
	s, err := Open(filepath.Join(dir, "cache"), 0)
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	s.ephemeral = true
	return s, nil
}

func prepare(dir string, quota int64) (*Store, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	s := &Store{dir: abs, quota: quota, keyed: make(map[string]*sync.Mutex)}
	if err := s.claim(); err != nil {
		return nil, err
	}
	for _, sub := range subdirectories {
		if err := os.MkdirAll(s.path(filepath.FromSlash(sub)), 0o700); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) claim() error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	if claimed, err := s.claimed(); claimed || err != nil {
		return err
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		if claimed, err := s.claimed(); claimed || err != nil {
			return err
		}
		return fmt.Errorf("%w: %s already contains other files", ErrNotStore, s.dir)
	}
	return os.WriteFile(s.path(markerName), []byte(markerText), 0o600)
}

func (s *Store) claimed() (bool, error) {
	info, err := os.Lstat(s.path(markerName))
	if err != nil {
		return false, nil
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("%w: %s", ErrNotStore, s.dir)
	}
	return true, nil
}

func (s *Store) Close() error {
	if s.release != nil {
		s.release()
		s.release = nil
	}
	if s.ephemeral {
		return os.RemoveAll(filepath.Dir(s.dir))
	}
	return nil
}

func (s *Store) Dir() string { return s.dir }

func (s *Store) SumDBDir() string { return s.path("sumdb") }

func (s *Store) path(parts ...string) string {
	return filepath.Join(append([]string{s.dir}, parts...)...)
}

func hexOf(digest string) (string, error) {
	h, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || !hexDigest.MatchString(h) {
		return "", fmt.Errorf("%w: %q", ErrDigest, digest)
	}
	return h, nil
}

func (s *Store) blobPath(digest string) (string, error) {
	h, err := hexOf(digest)
	if err != nil {
		return "", err
	}
	return s.path("blobs", "sha256", h[:2], h), nil
}

func (s *Store) Serialize(key string) (unlock func()) {
	s.mu.Lock()
	m := s.keyed[key]
	if m == nil {
		m = new(sync.Mutex)
		s.keyed[key] = m
	}
	s.mu.Unlock()
	m.Lock()
	return m.Unlock
}

func (s *Store) Temp() (*os.File, error) {
	return os.CreateTemp(s.path("tmp"), tempPrefix+"*")
}

func (s *Store) Commit(tmp, digest string) error {
	target, err := s.blobPath(digest)
	if err != nil {
		return err
	}
	actual, size, err := hashFile(tmp)
	if err != nil {
		return err
	}
	if actual != digest {
		return fmt.Errorf("%w: expected %s, found %s", ErrCorrupt, digest, actual)
	}
	defer s.Serialize("blob:" + digest)()
	if existing, _, err := hashFile(target); err == nil && existing == digest {
		return os.Remove(tmp)
	}
	if err := s.reserve(size); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	return atomicfile.Rename(tmp, target)
}

func (s *Store) reserve(size int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.quota > 0 && s.used+size > s.quota {
		return fmt.Errorf("%w: %d bytes in use, limit %d; run cache gc or raise the limit", ErrQuota, s.used, s.quota)
	}
	s.used += size
	return nil
}

func (s *Store) Put(data []byte) (string, error) {
	digest := jsonx.Digest(data)
	f, err := s.Temp()
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	if err := writeSync(f, data); err != nil {
		return "", err
	}
	return digest, s.Commit(f.Name(), digest)
}

func writeSync(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func (s *Store) Path(digest string) (string, error) {
	p, err := s.blobPath(digest)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: %s is not a regular file", ErrCorrupt, digest)
	}
	actual, _, err := hashFile(p)
	if err != nil {
		return "", err
	}
	if actual != digest {
		_ = os.Remove(p)
		return "", fmt.Errorf("%w: %s", ErrCorrupt, digest)
	}
	return p, nil
}

func (s *Store) Read(digest string) ([]byte, error) {
	p, err := s.blobPath(digest)
	if err != nil {
		return nil, err
	}
	data, err := atomicfile.ReadFile(p)
	if err != nil {
		return nil, err
	}
	if jsonx.Digest(data) != digest {
		_ = os.Remove(p)
		return nil, fmt.Errorf("%w: %s", ErrCorrupt, digest)
	}
	return data, nil
}

func hashFile(path string) (string, int64, error) {
	f, err := atomicfile.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), n, nil
}

func (s *Store) writeAtomic(target string, data []byte) error {
	f, err := s.Temp()
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := writeSync(f, data); err != nil {
		return err
	}
	return atomicfile.Rename(f.Name(), target)
}

func (s *Store) PutManifest(data []byte) (string, error) {
	digest := jsonx.Digest(data)
	h, err := hexOf(digest)
	if err != nil {
		return "", err
	}
	return digest, s.writeAtomic(s.path("manifests", h+".json"), data)
}

func (s *Store) Manifest(digest string) ([]byte, error) {
	h, err := hexOf(digest)
	if err != nil {
		return nil, err
	}
	data, err := atomicfile.ReadFile(s.path("manifests", h+".json"))
	if err != nil {
		return nil, err
	}
	if jsonx.Digest(data) != digest {
		return nil, fmt.Errorf("%w: manifest %s", ErrCorrupt, digest)
	}
	return data, nil
}

func (s *Store) indexPath(key string) string {
	sum := sha256.Sum256([]byte(key))
	return s.path("index", hex.EncodeToString(sum[:])+".json")
}

func (s *Store) PutIndex(key string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return s.writeAtomic(s.indexPath(key), data)
}

func (s *Store) Index(key string, out any) bool {
	data, err := atomicfile.ReadFile(s.indexPath(key))
	return err == nil && json.Unmarshal(data, out) == nil
}

func (s *Store) size(sub string) (int64, error) {
	var total int64
	err := filepath.WalkDir(s.path(sub), func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			info, err := d.Info()
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			total += info.Size()
		}
		return nil
	})
	return total, err
}

func (s *Store) DropIndex(key string) {
	_ = os.Remove(s.indexPath(key))
}
