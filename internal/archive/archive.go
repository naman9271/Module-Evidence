package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
	modzip "golang.org/x/mod/zip"
)

var (
	ErrInvalid = errors.New("invalid module zip")
	ErrLimit   = errors.New("archive exceeds a configured limit")
)

type Limits struct {
	MaxCompressed   int64
	MaxUncompressed int64
	MaxEntries      int
	MaxCaptured     int64
}

type Want struct {
	Bytes  int64
	Marker []byte
}

type Captured struct {
	Path   string
	Size   int64
	SHA256 string
	Data   []byte
	Capped bool
}

type Contents struct {
	H1           string
	Files        int
	Uncompressed int64
	Names        []string
	Captured     map[string]*Captured
}

var directoryEntry = []byte("PK\x01\x02")

func Read(ctx context.Context, path string, m module.Version, limits Limits, plan func(names []string) map[string]Want) (*Contents, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: not a regular file", ErrInvalid)
	}
	if info.Size() > limits.MaxCompressed {
		return nil, fmt.Errorf("%w: compressed size %d exceeds %d bytes", ErrLimit, info.Size(), limits.MaxCompressed)
	}
	if err := boundEntries(ctx, f, limits.MaxEntries); err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if len(zr.File) > limits.MaxEntries {
		return nil, fmt.Errorf("%w: %d entries exceed %d", ErrLimit, len(zr.File), limits.MaxEntries)
	}
	for _, zf := range zr.File {
		if zf.Mode()&(fs.ModeSymlink|fs.ModeDevice|fs.ModeNamedPipe|fs.ModeSocket|fs.ModeCharDevice|fs.ModeIrregular) != 0 {
			return nil, fmt.Errorf("%w: %q is not a regular file", ErrInvalid, zf.Name)
		}
	}
	if err := checkModuleZip(path, m); err != nil {
		return nil, err
	}
	return readContents(ctx, zr, m, limits, plan)
}

func checkModuleZip(path string, m module.Version) error {
	cf, err := modzip.CheckZip(m, path)
	var file *fs.PathError
	if errors.As(err, &file) {
		return err
	}
	if cf.SizeError != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, cf.SizeError)
	}
	if len(cf.Invalid) > 0 {
		first := cf.Invalid[0]
		return fmt.Errorf("%w: %d rejected entries, first %q: %v", ErrInvalid, len(cf.Invalid), first.Path, first.Err)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return nil
}

func boundEntries(ctx context.Context, f *os.File, limit int) error {
	defer f.Seek(0, io.SeekStart)
	count := 0
	var tail []byte
	buf := make([]byte, 1<<20)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := f.Read(buf)
		window := append(tail, buf[:n]...)
		count += bytes.Count(window, directoryEntry)
		if count > limit {
			return fmt.Errorf("%w: more than %d directory entries", ErrLimit, limit)
		}
		keep := min(len(window), len(directoryEntry)-1)
		tail = append([]byte(nil), window[len(window)-keep:]...)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

type counter struct {
	total int64
	limit int64
}

type entryReader struct {
	ctx     context.Context
	src     io.ReadCloser
	budget  *counter
	capture *Captured
	want    int64
	marker  []byte
	drop    func()
	sum     hash.Hash
}

func (r *entryReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.src.Read(p)
	r.budget.total += int64(n)
	if r.budget.total > r.budget.limit {
		return 0, fmt.Errorf("%w: uncompressed content exceeds %d bytes", ErrLimit, r.budget.limit)
	}
	if r.capture != nil && n > 0 {
		r.sum.Write(p[:n])
		r.capture.Size += int64(n)
		if room := r.want - int64(len(r.capture.Data)); room > 0 {
			r.capture.Data = append(r.capture.Data, p[:min(int64(n), room)]...)
		}
	}
	if err == io.EOF && r.capture != nil {
		r.capture.SHA256 = "sha256:" + hex.EncodeToString(r.sum.Sum(nil))
		r.capture.Capped = r.capture.Size > r.want
		if r.marker != nil && !bytes.Contains(r.capture.Data, r.marker) {
			r.drop()
		}
	}
	return n, err
}

func (r *entryReader) Close() error { return r.src.Close() }

func readContents(ctx context.Context, zr *zip.Reader, m module.Version, limits Limits, plan func([]string) map[string]Want) (*Contents, error) {
	prefix := m.Path + "@" + m.Version + "/"
	entries := make(map[string]*zip.File, len(zr.File))
	names := make([]string, 0, len(zr.File))
	c := &Contents{Captured: make(map[string]*Captured)}
	for _, zf := range zr.File {
		if entries[zf.Name] != nil {
			return nil, fmt.Errorf("%w: duplicate entry %q", ErrInvalid, zf.Name)
		}
		entries[zf.Name] = zf
		names = append(names, zf.Name)
		if rel := strings.TrimPrefix(zf.Name, prefix); rel != "" && !strings.HasSuffix(rel, "/") {
			c.Names = append(c.Names, rel)
		}
	}
	c.Files = len(c.Names)
	wants := plan(c.Names)
	budget := &counter{limit: limits.MaxUncompressed}
	open := func(name string) (io.ReadCloser, error) {
		src, err := entries[name].Open()
		if err != nil {
			return nil, err
		}
		er := &entryReader{ctx: ctx, src: src, budget: budget}
		rel := strings.TrimPrefix(name, prefix)
		if w, ok := wants[rel]; ok {
			er.capture = &Captured{Path: rel}
			er.want = min(w.Bytes, limits.MaxCaptured)
			er.marker = w.Marker
			er.drop = func() { delete(c.Captured, rel) }
			er.sum = sha256.New()
			c.Captured[rel] = er.capture
		}
		return er, nil
	}
	h1, err := dirhash.Hash1(names, open)
	if err != nil {
		if errors.Is(err, ErrLimit) || ctx.Err() != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	c.H1 = h1
	c.Uncompressed = budget.total
	return c, nil
}

func ModHash(data []byte) (string, error) {
	return dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	})
}
