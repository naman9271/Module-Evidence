package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/naman9271/Module-Evidence/internal/filelock"
)

var (
	ErrBusy = errors.New("cache is in use by another process")

	digestText = regexp.MustCompile(`sha256:([0-9a-f]{64})`)
	pinName    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Usage struct {
	Dir           string `json:"dir"`
	QuotaBytes    int64  `json:"quota_bytes"`
	BlobBytes     int64  `json:"blob_bytes"`
	Blobs         int    `json:"blobs"`
	Manifests     int    `json:"manifests"`
	Pins          int    `json:"pins"`
	SumDBBytes    int64  `json:"sumdb_bytes"`
	Unreferenced  int    `json:"unreferenced_blobs"`
	ReclaimableBy int64  `json:"reclaimable_bytes"`
}

type GCOptions struct {
	Apply       bool
	ManifestAge time.Duration
	Now         time.Time
	TempFileAge time.Duration
}

type GCResult struct {
	Applied    bool     `json:"applied"`
	Blobs      []string `json:"blobs"`
	Manifests  []string `json:"manifests"`
	TempFiles  int      `json:"temp_files"`
	IndexFiles int      `json:"index_files"`
	FreedBytes int64    `json:"freed_bytes"`
}

func OpenExisting(dir string, quota int64) (*Store, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"", markerName, "blobs", filepath.Join("blobs", "sha256"), "manifests"} {
		if _, err := os.Lstat(filepath.Join(abs, name)); err != nil {
			return nil, fmt.Errorf("%w: %s", ErrNotStore, abs)
		}
	}
	if err := ownsDirectories(abs); err != nil {
		return nil, err
	}
	return Open(abs, quota)
}

func ownsDirectories(dir string) error {
	for _, name := range slices.Concat([]string{"blobs"}, subdirectories) {
		info, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(name)))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: %s in %s is not a directory of its own", ErrNotStore, name, dir)
		}
	}
	return nil
}

func (s *Store) references() (map[string]bool, error) {
	refs := make(map[string]bool)
	for _, sub := range []string{"manifests", "pins"} {
		entries, err := os.ReadDir(s.path(sub))
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			data, err := os.ReadFile(s.path(sub, e.Name()))
			if err != nil {
				return nil, err
			}
			collect(refs, data)
		}
	}
	return refs, nil
}

func collect(refs map[string]bool, data []byte) {
	for _, m := range digestText.FindAllSubmatch(data, -1) {
		refs[string(m[1])] = true
	}
}

type blobFile struct {
	hex  string
	path string
	size int64
}

func (s *Store) blobs() ([]blobFile, error) {
	var out []blobFile
	err := filepath.WalkDir(s.path("blobs", "sha256"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() || !hexDigest.MatchString(d.Name()) || filepath.Base(filepath.Dir(p)) != d.Name()[:2] {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		out = append(out, blobFile{hex: d.Name(), path: p, size: info.Size()})
		return nil
	})
	return out, err
}

func (s *Store) Usage() (Usage, error) {
	u := Usage{Dir: s.dir, QuotaBytes: s.quota}
	refs, err := s.references()
	if err != nil {
		return u, err
	}
	blobs, err := s.blobs()
	if err != nil {
		return u, err
	}
	for _, b := range blobs {
		u.Blobs++
		u.BlobBytes += b.size
		if !refs[b.hex] {
			u.Unreferenced++
			u.ReclaimableBy += b.size
		}
	}
	for sub, count := range map[string]*int{"manifests": &u.Manifests, "pins": &u.Pins} {
		entries, err := os.ReadDir(s.path(sub))
		if err != nil {
			return u, err
		}
		*count = len(entries)
	}
	u.SumDBBytes, err = s.size("sumdb")
	return u, err
}

func (s *Store) GC(opts GCOptions) (GCResult, error) {
	res := GCResult{Applied: opts.Apply, Blobs: []string{}, Manifests: []string{}}
	if opts.Apply {
		if s.release != nil {
			s.release()
			s.release = nil
		}
		release, err := filelock.TryExclusive(s.path("locks", "store.lock"))
		if err != nil {
			return res, fmt.Errorf("%w: %v", ErrBusy, err)
		}
		defer func() {
			release()
			s.release, _ = filelock.Shared(s.path("locks", "store.lock"))
		}()
	}
	if err := ownsDirectories(s.dir); err != nil {
		return res, err
	}
	keep, drop, err := s.partitionManifests(opts)
	if err != nil {
		return res, err
	}
	for _, name := range drop {
		res.Manifests = append(res.Manifests, "sha256:"+strings.TrimSuffix(name, ".json"))
		if opts.Apply {
			if err := os.Remove(s.path("manifests", name)); err != nil {
				return res, err
			}
		}
	}
	blobs, err := s.blobs()
	if err != nil {
		return res, err
	}
	for _, b := range blobs {
		if keep[b.hex] {
			continue
		}
		res.Blobs = append(res.Blobs, "sha256:"+b.hex)
		res.FreedBytes += b.size
		if opts.Apply {
			if err := os.Remove(b.path); err != nil {
				return res, err
			}
		}
	}
	slices.Sort(res.Blobs)
	if res.TempFiles, err = s.sweepTemp(opts); err != nil {
		return res, err
	}
	res.IndexFiles, err = s.sweepIndex(opts, keep)
	return res, err
}

func (s *Store) partitionManifests(opts GCOptions) (keep map[string]bool, drop []string, err error) {
	keep = make(map[string]bool)
	pins, err := os.ReadDir(s.path("pins"))
	if err != nil {
		return nil, nil, err
	}
	for _, e := range pins {
		data, err := os.ReadFile(s.path("pins", e.Name()))
		if err != nil {
			return nil, nil, err
		}
		collect(keep, data)
	}
	manifests, err := os.ReadDir(s.path("manifests"))
	if err != nil {
		return nil, nil, err
	}
	for _, e := range manifests {
		digest, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !hexDigest.MatchString(digest) || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return nil, nil, err
		}
		if opts.ManifestAge > 0 && !keep[digest] && opts.Now.Sub(info.ModTime()) > opts.ManifestAge {
			drop = append(drop, e.Name())
			continue
		}
		data, err := os.ReadFile(s.path("manifests", e.Name()))
		if err != nil {
			return nil, nil, err
		}
		collect(keep, data)
	}
	return keep, drop, nil
}

func (s *Store) sweepTemp(opts GCOptions) (int, error) {
	entries, err := os.ReadDir(s.path("tmp"))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !strings.HasPrefix(e.Name(), tempPrefix) || !info.Mode().IsRegular() || opts.Now.Sub(info.ModTime()) < opts.TempFileAge {
			continue
		}
		n++
		if opts.Apply {
			if err := os.Remove(s.path("tmp", e.Name())); err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

func (s *Store) sweepIndex(opts GCOptions, keep map[string]bool) (int, error) {
	entries, err := os.ReadDir(s.path("index"))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".json"); !ok || !hexDigest.MatchString(name) || !e.Type().IsRegular() {
			continue
		}
		data, err := os.ReadFile(s.path("index", e.Name()))
		if err != nil {
			return n, err
		}
		refs := make(map[string]bool)
		collect(refs, data)
		live := len(refs) > 0
		for h := range refs {
			live = live && keep[h]
		}
		if live {
			continue
		}
		n++
		if opts.Apply {
			if err := os.Remove(s.path("index", e.Name())); err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

func (s *Store) Pin(name string, digests []string) error {
	h, err := hexOf(name)
	if err != nil {
		return err
	}
	return s.writeAtomic(s.path("pins", h), []byte(strings.Join(digests, "\n")+"\n"))
}

func (s *Store) Unpin(name string) error {
	h, err := hexOf(name)
	if err != nil || !pinName.MatchString(h) {
		return ErrDigest
	}
	return os.Remove(s.path("pins", h))
}
