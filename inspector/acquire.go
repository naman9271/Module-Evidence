package inspector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/egress"
	"github.com/naman9271/Module-Evidence/internal/fetch"
	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/store"
)

type blob struct {
	path   string
	digest string
	size   int64
	staged bool
	key    string
	record evidence.Acquisition
}

func (b *blob) read() ([]byte, error) {
	data, err := os.ReadFile(b.path)
	if data == nil && err == nil {
		data = []byte{}
	}
	return data, err
}

type want struct {
	kind      evidence.ArtifactKind
	source    evidence.SourceKind
	local     string
	url       string
	maxBytes  int64
	timeout   time.Duration
	immutable bool
}

type indexEntry struct {
	Digest      string               `json:"digest"`
	Acquisition evidence.Acquisition `json:"acquisition"`
}

type session struct {
	*Inspector
	ref          identity.Ref
	private      bool
	run          evidence.Run
	acquisitions []evidence.Acquisition
	temps        []string
	blobs        map[evidence.ArtifactKind]*blob
	incomplete   []string
	limitations  []string
	diagnostics  []evidence.Diagnostic
	unavailable  []string
}

func (s *session) cleanup() {
	for _, p := range s.temps {
		_ = os.Remove(p)
	}
}

func (s *session) note(code string, severity evidence.Severity, format string, args ...any) {
	s.diagnostics = append(s.diagnostics, evidence.Diagnostic{Code: code, Severity: severity, Message: fmt.Sprintf(format, args...)})
}

func (s *session) record(a evidence.Acquisition) string {
	a.ID = fmt.Sprintf("acq-%d", len(s.acquisitions)+1)
	s.acquisitions = append(s.acquisitions, a)
	return a.ID
}

func (s *session) acquire(ctx context.Context, w want) (*blob, fetch.Outcome, error) {
	base := evidence.Acquisition{Kind: w.kind, Source: w.source, ObservedAt: s.opts.Now().UTC()}
	if w.local != "" {
		return s.importLocal(ctx, w, base)
	}
	base.Endpoint = w.url
	if s.private {
		base.Outcome, base.Reason = string(fetch.Blocked), egress.ErrPrivate.Error()
		base.Endpoint = ""
		s.record(base)
		return nil, fetch.Blocked, nil
	}
	key := string(w.kind) + " " + w.url
	defer s.store.Serialize(key)()
	if b := s.cached(key, w); b != nil {
		return b, fetch.OK, nil
	}
	if s.opts.Offline {
		base.Outcome, base.Reason = string(fetch.OfflineDenied), "not cached and network access is disabled"
		s.record(base)
		return nil, fetch.OfflineDenied, nil
	}
	return s.download(ctx, w, base, key)
}

func (s *session) cached(key string, w want) *blob {
	if !w.immutable && !s.opts.Offline {
		return nil
	}
	var entry indexEntry
	if !s.store.Index(key, &entry) {
		return nil
	}
	path, err := s.store.Path(entry.Digest)
	if err != nil {
		if errors.Is(err, store.ErrCorrupt) {
			s.note("cache_entry_corrupt", evidence.SeverityWarning, "a cached %s did not match its digest and was discarded", w.kind)
		}
		return nil
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() > w.maxBytes {
		return nil
	}
	a := entry.Acquisition
	a.FromCache = true
	a.ID = s.record(a)
	b := &blob{path: path, digest: entry.Digest, size: info.Size(), key: key, record: a}
	s.blobs[w.kind] = b
	return b
}

func (s *session) temp() (*os.File, error) {
	f, err := s.store.Temp()
	if err == nil {
		s.temps = append(s.temps, f.Name())
	}
	return f, err
}

func (s *session) download(ctx context.Context, w want, base evidence.Acquisition, key string) (*blob, fetch.Outcome, error) {
	f, err := s.temp()
	if err != nil {
		return nil, "", err
	}
	resp, err := s.client.ToFile(ctx, fetch.Request{URL: w.url, MaxBytes: w.maxBytes, Timeout: w.timeout}, f)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if ctx.Err() != nil {
		return nil, "", ctx.Err()
	}
	if err != nil {
		var fe *fetch.Error
		if !errors.As(err, &fe) {
			return nil, "", err
		}
		base.Outcome, base.HTTPStatus, base.Attempts = string(fe.Outcome), fe.Status, fe.Attempts
		if fe.Err != nil {
			base.Reason = fe.Err.Error()
		}
		s.record(base)
		return nil, fe.Outcome, nil
	}
	base.ArtifactID = resp.SHA256
	base.Outcome = string(fetch.OK)
	base.HTTPStatus = resp.Status
	base.MediaType = resp.MediaType
	base.Attempts = resp.Attempts
	base.ObservedAt = resp.ObservedAt
	if resp.FinalURL != resp.URL {
		base.Reason = "served after redirect from " + resp.FinalURL
	}
	base.ID = s.record(base)
	b := &blob{path: f.Name(), digest: resp.SHA256, size: resp.Size, staged: true, key: key, record: base}
	s.blobs[w.kind] = b
	return b, fetch.OK, nil
}

func (s *session) importLocal(ctx context.Context, w want, base evidence.Acquisition) (*blob, fetch.Outcome, error) {
	base.Source = evidence.SourceLocalFile
	src, err := os.Open(w.local)
	if err != nil {
		return nil, "", fmt.Errorf("local %s: %w", w.kind, err)
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return nil, "", err
	}
	if !info.Mode().IsRegular() {
		return nil, "", fmt.Errorf("local %s is not a regular file", w.kind)
	}
	if info.Size() > w.maxBytes {
		base.Outcome = string(fetch.LimitExceeded)
		base.Reason = fmt.Sprintf("file is %d bytes, limit is %d", info.Size(), w.maxBytes)
		s.record(base)
		return nil, fetch.LimitExceeded, nil
	}
	f, err := s.temp()
	if err != nil {
		return nil, "", err
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(src, w.maxBytes+1))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, "", err
	}
	if n > w.maxBytes {
		return nil, "", fmt.Errorf("local %s grew while it was read", w.kind)
	}
	base.ArtifactID = "sha256:" + hex.EncodeToString(sum.Sum(nil))
	base.Outcome = string(fetch.OK)
	base.ID = s.record(base)
	b := &blob{path: f.Name(), digest: base.ArtifactID, size: n, staged: true, record: base}
	s.blobs[w.kind] = b
	return b, fetch.OK, nil
}

func (s *session) commit() error {
	for _, b := range s.blobs {
		if !b.staged {
			continue
		}
		if err := s.store.Commit(b.path, b.digest); err != nil {
			return err
		}
		b.staged = false
		path, err := s.store.Path(b.digest)
		if err != nil {
			return err
		}
		b.path = path
		if b.key == "" {
			continue
		}
		record := b.record
		record.ID = ""
		if err := s.store.PutIndex(b.key, indexEntry{Digest: b.digest, Acquisition: record}); err != nil {
			return err
		}
	}
	return nil
}
