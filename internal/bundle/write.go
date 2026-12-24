package bundle

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/atomicfile"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/version"
)

type Source interface {
	Path(digest string) (string, error)
}

type Input struct {
	Report *evidence.Report
	Data   []byte
}

type Options struct {
	Profile            evidence.Profile
	IncludeLicenseText bool
	Directory          bool
	Overwrite          bool
}

type plan struct {
	manifest *evidence.BundleManifest
	data     []byte
	files    []file
}

type file struct {
	name string
	data []byte
	path string
	size int64
}

func Write(ctx context.Context, target string, inputs []Input, attempts []evidence.Attempt, src Source, opts Options) (*evidence.BundleManifest, string, error) {
	p, err := build(inputs, attempts, src, opts)
	if err != nil {
		return nil, "", err
	}
	if opts.Directory {
		err = writeDirectory(ctx, target, p, opts.Overwrite)
	} else {
		err = writeTar(ctx, target, p, opts.Overwrite)
	}
	if err != nil {
		return nil, "", err
	}
	return p.manifest, jsonx.Digest(p.data), nil
}

func build(inputs []Input, attempts []evidence.Attempt, src Source, opts Options) (*plan, error) {
	if len(inputs) == 0 && len(attempts) == 0 {
		return nil, errors.New("a bundle needs at least one report or attempt")
	}
	m := &evidence.BundleManifest{
		SchemaVersion: evidence.SchemaVersion,
		Kind:          evidence.KindBundleManifest,
		ToolVersion:   version.Tool,
		Profile:       opts.Profile,
		Reports:       []evidence.ManifestReport{},
		Attempts:      slices.Clone(attempts),
		Blobs:         []evidence.ManifestBlob{},
		Rights:        rightsText,
	}
	p := &plan{manifest: m}
	blobs := make(map[string]*evidence.ManifestBlob)
	replayable := len(inputs) > 0
	inputs = slices.Clone(inputs)
	slices.SortFunc(inputs, func(a, b Input) int {
		return strings.Compare(a.Report.Module.String()+jsonx.Digest(a.Data), b.Report.Module.String()+jsonx.Digest(b.Data))
	})
	for _, in := range inputs {
		digest := jsonx.Digest(in.Data)
		m.Reports = append(m.Reports, evidence.ManifestReport{
			Digest: digest, SizeBytes: int64(len(in.Data)), Module: in.Report.Module.String(), SemanticDigest: in.Report.SemanticDigest,
		})
		p.files = append(p.files, file{name: reportPath(digest), data: in.Data, size: int64(len(in.Data))})
		kinds := make(map[evidence.ArtifactKind]bool)
		for _, a := range in.Report.Artifacts {
			if addBlob(blobs, a, opts, src) {
				kinds[a.Kind] = true
			}
		}
		replayable = replayable && kinds[evidence.ArtifactZip] && kinds[evidence.ArtifactMod]
	}
	if err := p.finishBlobs(blobs, src); err != nil {
		return nil, err
	}
	m.ReplayLevel, m.Limitations = offered(m, replayable)
	if m.Attempts == nil {
		m.Attempts = []evidence.Attempt{}
	}
	documents := []file{{name: readmeName, data: readmeDocument(m)}, {name: versionName, data: versionDocument()}}
	m.Documents = []evidence.ManifestDocument{}
	for i, d := range documents {
		documents[i].size = int64(len(d.data))
		m.Documents = append(m.Documents, evidence.ManifestDocument{Name: d.name, Digest: jsonx.Digest(d.data)})
	}
	data, err := evidence.Encode(m)
	if err != nil {
		return nil, err
	}
	p.data = data
	p.files = slices.Concat([]file{{name: manifestName, data: data, size: int64(len(data))}}, documents, p.files)
	return p, nil
}

func addBlob(blobs map[string]*evidence.ManifestBlob, a evidence.Artifact, opts Options, src Source) bool {
	b := blobs[a.ID]
	if b == nil {
		b = &evidence.ManifestBlob{Digest: a.ID, SizeBytes: a.SizeBytes, MediaType: mediaType(a.Kind)}
		blobs[a.ID] = b
	}
	if !slices.Contains(b.Roles, a.Kind) {
		b.Roles = append(b.Roles, a.Kind)
		slices.Sort(b.Roles)
	}
	wanted := opts.Profile == evidence.ProfileFull || opts.IncludeLicenseText && a.Kind == evidence.ArtifactFile
	if wanted && a.Disposition == evidence.DispositionStored && !b.Embedded {
		if _, err := src.Path(a.ID); err == nil {
			b.Embedded, b.Required = true, true
		}
	}
	return b.Embedded
}

func mediaType(kind evidence.ArtifactKind) string {
	switch kind {
	case evidence.ArtifactZip:
		return "application/zip"
	case evidence.ArtifactInfo, evidence.ArtifactDepsDev, evidence.ArtifactAssertions, evidence.ArtifactSumDBProof:
		return "application/json"
	}
	return "text/plain"
}

func (p *plan) finishBlobs(blobs map[string]*evidence.ManifestBlob, src Source) error {
	digests := make([]string, 0, len(blobs))
	for d := range blobs {
		digests = append(digests, d)
	}
	slices.Sort(digests)
	for _, d := range digests {
		b := blobs[d]
		p.manifest.Blobs = append(p.manifest.Blobs, *b)
		if !b.Embedded {
			continue
		}
		path, err := src.Path(d)
		if err != nil {
			return err
		}
		p.files = append(p.files, file{name: blobPath(d), path: path, size: b.SizeBytes})
	}
	return nil
}

func offered(m *evidence.BundleManifest, replayable bool) (evidence.ReplayLevel, []string) {
	limits := []string{"manifest_is_not_signed", "mutable_sources_are_not_refreshed"}
	embedded, missing := 0, 0
	for _, b := range m.Blobs {
		if b.Embedded {
			embedded++
		} else {
			missing++
		}
	}
	if missing > 0 {
		limits = append(limits, "absent_files_cannot_be_checked")
	}
	level := evidence.L0
	switch {
	case replayable:
		level = evidence.L2
	case embedded > 0:
		level = evidence.L1
	}
	if m.Profile == evidence.ProfileFull && !replayable {
		limits = append(limits, "some_reports_lack_replay_inputs")
	}
	slices.Sort(limits)
	return level, limits
}

func writeTar(ctx context.Context, target string, p *plan, overwrite bool) error {
	out, err := atomicfile.Create(target, overwrite)
	if err != nil {
		return err
	}
	defer out.Abort()
	tw := tar.NewWriter(out)
	for _, f := range p.files {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: f.name, Mode: 0o644, Size: f.size, ModTime: time.Unix(0, 0).UTC(), Format: tar.FormatPAX}); err != nil {
			return err
		}
		if err := f.copyTo(tw); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return out.Commit()
}

func (f file) copyTo(w io.Writer) error {
	if f.path == "" {
		_, err := w.Write(f.data)
		return err
	}
	src, err := os.Open(f.path)
	if err != nil {
		return err
	}
	defer src.Close()
	n, err := io.Copy(w, io.LimitReader(src, f.size+1))
	if err == nil && n != f.size {
		err = fmt.Errorf("%s changed size while it was exported", f.name)
	}
	return err
}

func writeDirectory(ctx context.Context, target string, p *plan, overwrite bool) error {
	if _, err := os.Lstat(target); err == nil {
		if overwrite {
			return fmt.Errorf("%s exists; directory bundles are never overwritten", target)
		}
		return fmt.Errorf("%w: %s", os.ErrExist, target)
	}
	parent := filepath.Dir(filepath.Clean(target))
	tmp, err := os.MkdirTemp(parent, ".bundle-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, f := range p.files {
		if err := ctx.Err(); err != nil {
			return err
		}
		dst := filepath.Join(tmp, filepath.FromSlash(f.name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		err = f.copyTo(out)
		if closeErr := out.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	return atomicfile.Rename(tmp, target)
}
