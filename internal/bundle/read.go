package bundle

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
)

type Bundle struct {
	Manifest       *evidence.BundleManifest
	ManifestDigest string
	Reports        []Input
	Problems       []string

	blobs   map[string]string
	present map[string]bool
	tmp     string
}

func (b *Bundle) Close() error {
	if b.tmp == "" {
		return nil
	}
	return os.RemoveAll(b.tmp)
}

func (b *Bundle) Path(digest string) (string, error) {
	p, ok := b.blobs[digest]
	if !ok {
		return "", fmt.Errorf("%w: %s is not embedded", os.ErrNotExist, digest)
	}
	return p, nil
}

func (b *Bundle) Read(digest string) ([]byte, error) {
	p, err := b.Path(digest)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	if jsonx.Digest(data) != digest {
		return nil, fmt.Errorf("%w: %s", ErrTamper, digest)
	}
	return data, nil
}

func (b *Bundle) BlobCount() int { return len(b.blobs) }

type entrySource interface {
	next() (name string, size int64, r io.Reader, err error)
	close() error
}

func Open(path string, maxTotal int64) (*Bundle, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	var src entrySource
	switch {
	case info.IsDir():
		src, err = openDirectory(path)
	case info.Mode().IsRegular():
		src, err = openTar(path)
	default:
		err = fmt.Errorf("%w: not a file or directory", ErrInvalid)
	}
	if err != nil {
		return nil, err
	}
	defer src.close()
	tmp, err := os.MkdirTemp("", "moduleevidence-bundle-*")
	if err != nil {
		return nil, err
	}
	b := &Bundle{blobs: make(map[string]string), present: make(map[string]bool), tmp: tmp}
	if err := b.load(src, maxTotal); err != nil {
		b.Close()
		return nil, err
	}
	return b, nil
}

func (b *Bundle) load(src entrySource, maxTotal int64) error {
	name, size, r, err := src.next()
	if err != nil {
		return invalid(err)
	}
	if name != manifestName {
		return fmt.Errorf("%w: first entry is %q, want %s", ErrInvalid, name, manifestName)
	}
	data, err := readBounded(r, size, maxManifestBytes)
	if err != nil {
		return err
	}
	b.ManifestDigest = jsonx.Digest(data)
	b.Manifest, err = evidence.DecodeBundleManifest(data)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := b.checkManifest(maxTotal); err != nil {
		return err
	}
	b.present[name] = true
	for count := 1; ; count++ {
		name, size, r, err := src.next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return invalid(err)
		}
		if count > maxFiles {
			return fmt.Errorf("%w: more than %d files", ErrLimit, maxFiles)
		}
		if b.present[name] {
			return fmt.Errorf("%w: duplicate entry %q", ErrInvalid, name)
		}
		b.present[name] = true
		if err := b.entry(name, size, r); err != nil {
			return err
		}
	}
	return b.checkComplete()
}

func invalid(err error) error {
	if errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: empty", ErrInvalid)
	}
	if errors.Is(err, ErrInvalid) {
		return err
	}
	return fmt.Errorf("%w: %v", ErrInvalid, err)
}

func readBounded(r io.Reader, size, limit int64) ([]byte, error) {
	if size > limit {
		return nil, fmt.Errorf("%w: entry of %d bytes", ErrLimit, size)
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, invalid(err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: entry larger than %d bytes", ErrLimit, limit)
	}
	return data, nil
}

func (b *Bundle) checkManifest(maxTotal int64) error {
	m := b.Manifest
	var total int64
	seen := make(map[string]bool)
	for _, r := range m.Reports {
		if seen[r.Digest] {
			return fmt.Errorf("%w: report %s listed twice", ErrInvalid, r.Digest)
		}
		seen[r.Digest] = true
		total += r.SizeBytes
	}
	clear(seen)
	for _, blob := range m.Blobs {
		if seen[blob.Digest] {
			return fmt.Errorf("%w: blob %s listed twice", ErrInvalid, blob.Digest)
		}
		seen[blob.Digest] = true
		if blob.Required && !blob.Embedded {
			return fmt.Errorf("%w: blob %s is required but not embedded", ErrInvalid, blob.Digest)
		}
		if blob.Embedded {
			total += blob.SizeBytes
		}
		if total > maxTotal || total < 0 {
			return fmt.Errorf("%w: declared content exceeds %d bytes", ErrLimit, maxTotal)
		}
	}
	return nil
}

func (b *Bundle) entry(name string, size int64, r io.Reader) error {
	if match := reportName.FindStringSubmatch(name); match != nil {
		return b.report("sha256:"+match[1], size, r)
	}
	if match := blobName.FindStringSubmatch(name); match != nil {
		return b.blob("sha256:"+match[1], match[1], size, r)
	}
	for _, d := range b.Manifest.Documents {
		if d.Name != name {
			continue
		}
		data, err := readBounded(r, size, 1<<20)
		if err != nil {
			return err
		}
		if jsonx.Digest(data) != d.Digest {
			b.problem("%s does not match its digest", name)
		}
		return nil
	}
	return fmt.Errorf("%w: unexpected entry %q", ErrInvalid, name)
}

func (b *Bundle) problem(format string, args ...any) {
	b.Problems = append(b.Problems, fmt.Sprintf(format, args...))
}

func (b *Bundle) report(digest string, size int64, r io.Reader) error {
	i := slices.IndexFunc(b.Manifest.Reports, func(m evidence.ManifestReport) bool { return m.Digest == digest })
	if i < 0 {
		return fmt.Errorf("%w: report %s is not in the manifest", ErrInvalid, digest)
	}
	listed := b.Manifest.Reports[i]
	data, err := readBounded(r, size, maxReportBytes)
	if err != nil {
		return err
	}
	if jsonx.Digest(data) != digest || int64(len(data)) != listed.SizeBytes {
		b.problem("report %s does not match its digest", digest)
		return nil
	}
	report, err := evidence.DecodeReport(data)
	if err != nil {
		if errors.Is(err, evidence.ErrUnsupportedSchema) {
			return err
		}
		b.problem("report %s: %v", digest, err)
		return nil
	}
	if report.Module.String() != listed.Module || report.SemanticDigest != listed.SemanticDigest {
		b.problem("report %s does not match its manifest entry", digest)
	}
	b.Reports = append(b.Reports, Input{Report: report, Data: data})
	return nil
}

func (b *Bundle) blob(digest, hexName string, size int64, r io.Reader) error {
	i := slices.IndexFunc(b.Manifest.Blobs, func(m evidence.ManifestBlob) bool { return m.Digest == digest && m.Embedded })
	if i < 0 {
		return fmt.Errorf("%w: file %s is not in the manifest", ErrInvalid, digest)
	}
	want := b.Manifest.Blobs[i].SizeBytes
	if size != want {
		b.problem("file %s has %d bytes, manifest says %d", digest, size, want)
		return nil
	}
	path := filepath.Join(b.tmp, hexName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(r, want+1))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return invalid(err)
	}
	if n != want || "sha256:"+hex.EncodeToString(sum.Sum(nil)) != digest {
		b.problem("file %s does not match its digest", digest)
		return os.Remove(path)
	}
	b.blobs[digest] = path
	return nil
}

func (b *Bundle) checkComplete() error {
	for _, r := range b.Manifest.Reports {
		if !b.present[reportPath(r.Digest)] {
			b.problem("report %s is missing", r.Digest)
		}
	}
	for _, blob := range b.Manifest.Blobs {
		if blob.Embedded && !b.present[blobPath(blob.Digest)] {
			b.problem("file %s is missing", blob.Digest)
		}
	}
	for _, d := range b.Manifest.Documents {
		if !b.present[d.Name] {
			b.problem("%s is missing", d.Name)
		}
	}
	b.checkReferences()
	return nil
}

func (b *Bundle) checkReferences() {
	sizes := make(map[string]int64)
	embedded := make(map[string]bool)
	for _, blob := range b.Manifest.Blobs {
		sizes[blob.Digest] = blob.SizeBytes
		embedded[blob.Digest] = blob.Embedded
	}
	known := make(map[string]string)
	replayable := len(b.Reports) > 0
	for _, in := range b.Reports {
		known[jsonx.Digest(in.Data)] = in.Report.Module.String()
		kinds := make(map[evidence.ArtifactKind]bool)
		for _, a := range in.Report.Artifacts {
			kinds[a.Kind] = kinds[a.Kind] || embedded[a.ID]
			if size, ok := sizes[a.ID]; !ok || size != a.SizeBytes {
				b.problem("%s refers to file %s, which the manifest does not describe", in.Report.Module, a.ID)
			}
		}
		replayable = replayable && kinds[evidence.ArtifactZip] && kinds[evidence.ArtifactMod]
	}
	if level, _ := offered(b.Manifest, replayable); level != b.Manifest.ReplayLevel {
		b.problem("the manifest offers replay level %s but its files allow %s", b.Manifest.ReplayLevel, level)
	}
	for _, a := range b.Manifest.Attempts {
		if a.ReportDigest != "" && known[a.ReportDigest] != a.Path+"@"+a.Version {
			b.problem("the attempt for %s@%s names a report that is not in the bundle", a.Path, a.Version)
		}
	}
}

type tarSource struct {
	f *os.File
	r *tar.Reader
}

func openTar(path string) (entrySource, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return &tarSource{f: f, r: tar.NewReader(f)}, nil
}

func (t *tarSource) next() (string, int64, io.Reader, error) {
	h, err := t.r.Next()
	if err == io.EOF {
		return "", 0, nil, t.trailer()
	}
	if err != nil {
		return "", 0, nil, err
	}
	if h.Typeflag != tar.TypeReg {
		return "", 0, nil, fmt.Errorf("%w: entry %q is not a regular file", ErrInvalid, h.Name)
	}
	for record := range h.PAXRecords {
		if strings.HasPrefix(record, "GNU.sparse.") {
			return "", 0, nil, fmt.Errorf("%w: entry %q is a sparse file", ErrInvalid, h.Name)
		}
	}
	return h.Name, h.Size, t.r, nil
}

func (t *tarSource) trailer() error {
	rest, err := io.ReadAll(io.LimitReader(t.f, 1<<20))
	if err != nil {
		return err
	}
	if len(rest) == 1<<20 || len(bytes.Trim(rest, "\x00")) > 0 {
		return fmt.Errorf("%w: data after the end of the archive", ErrInvalid)
	}
	return io.EOF
}

func (t *tarSource) close() error { return t.f.Close() }

type directorySource struct {
	root    *os.Root
	names   []string
	current *os.File
}

func openDirectory(path string) (entrySource, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	d := &directorySource{root: root}
	err = fs.WalkDir(root.FS(), ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			return nil
		}
		if !e.Type().IsRegular() {
			return fmt.Errorf("%w: entry %q is not a regular file", ErrInvalid, p)
		}
		if len(d.names) > maxFiles {
			return ErrLimit
		}
		if p != manifestName {
			d.names = append(d.names, p)
		}
		return nil
	})
	if err != nil {
		root.Close()
		return nil, err
	}
	slices.SortFunc(d.names, strings.Compare)
	d.names = append([]string{manifestName}, d.names...)
	return d, nil
}

func (d *directorySource) next() (string, int64, io.Reader, error) {
	if d.current != nil {
		d.current.Close()
		d.current = nil
	}
	if len(d.names) == 0 {
		return "", 0, nil, io.EOF
	}
	name := d.names[0]
	d.names = d.names[1:]
	f, err := d.root.Open(filepath.FromSlash(name))
	if err != nil {
		return "", 0, nil, err
	}
	d.current = f
	info, err := f.Stat()
	if err != nil {
		return "", 0, nil, err
	}
	return name, info.Size(), f, nil
}

func (d *directorySource) close() error {
	if d.current != nil {
		d.current.Close()
	}
	return d.root.Close()
}
