package cli

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/report"
	"github.com/naman9271/Module-Evidence/internal/store"
	"github.com/naman9271/Module-Evidence/internal/version"
)

func (a *App) cache(ctx context.Context, args []string) (int, error) {
	if len(args) > 0 {
		switch args[0] {
		case "status":
			return a.cacheStatus(args[1:])
		case "gc":
			return a.cacheGC(args[1:])
		case "pin":
			return a.cachePin(ctx, args[1:])
		case "unpin":
			return a.cacheUnpin(args[1:])
		}
	}
	return 0, usagef("expected: cache status, gc, pin or unpin")
}

type cacheFlags struct {
	dir string
	cfg string
	out outputFlags
}

func (c *cacheFlags) register(f *flags) {
	f.StringVar(&c.dir, "cache-dir", "", "cache `directory`")
	f.StringVar(&c.cfg, "config", "", "configuration `file` with the cache size limit")
	c.out.register(f, "write the result to this `file`")
}

func (a *App) openStore(c *cacheFlags) (*store.Store, error) {
	if err := c.out.check(); err != nil {
		return nil, err
	}
	cfg := config.Default()
	if c.cfg != "" {
		var err error
		if cfg, err = config.Load(c.cfg); err != nil {
			return nil, err
		}
	}
	dir, err := a.cachePath(c.dir, false)
	if err != nil {
		return nil, err
	}
	s, err := store.OpenExisting(dir, cfg.Limits.CacheBytes)
	if errors.Is(err, store.ErrNotStore) {
		return nil, usageError{err}
	}
	return s, err
}

func (a *App) cacheStatus(args []string) (int, error) {
	var c cacheFlags
	f := a.flags("cache status", "")
	c.register(f)
	if _, err := f.parse(args, 0); err != nil {
		return 0, err
	}
	s, err := a.openStore(&c)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	u, err := s.Usage()
	if err != nil {
		return 0, err
	}
	return ExitOK, a.emit(document{json: u, table: func(t *report.Table) {
		t.Row("CACHE", "%s", u.Dir)
		t.Row("FILES", "%d files, %d bytes of %d allowed", u.Blobs, u.BlobBytes, u.QuotaBytes)
		t.Row("REPORTS", "%d stored, %d pinned bundles", u.Manifests, u.Pins)
		t.Row("LOG", "%d bytes of checksum log data", u.SumDBBytes)
		t.Row("UNUSED", "%d files, %d bytes not referenced by any report or pin", u.Unreferenced, u.ReclaimableBy)
	}}, c.out, false)
}

func (a *App) cacheGC(args []string) (int, error) {
	var c cacheFlags
	var dry, apply bool
	var age time.Duration
	f := a.flags("cache gc", "")
	c.register(f)
	f.BoolVar(&dry, "dry-run", false, "only show what would be removed; this is the default")
	f.BoolVar(&apply, "apply", false, "remove the files")
	f.DurationVar(&age, "older-than", 0, "also drop unpinned reports older than this, for example 720h")
	if _, err := f.parse(args, 0); err != nil {
		return 0, err
	}
	if dry && apply {
		return 0, usagef("--dry-run and --apply cannot be used together")
	}
	if age < 0 {
		return 0, usagef("--older-than must not be negative")
	}
	s, err := a.openStore(&c)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	res, err := s.GC(store.GCOptions{Apply: apply, ManifestAge: age, Now: a.Now(), TempFileAge: 24 * time.Hour})
	if err != nil {
		return 0, err
	}
	verb := "would remove"
	if res.Applied {
		verb = "removed"
	}
	return ExitOK, a.emit(document{json: res, table: func(t *report.Table) {
		t.Row("CACHE GC", "%s %d files (%d bytes), %d reports, %d index entries, %d temporary files", verb, len(res.Blobs), res.FreedBytes, len(res.Manifests), res.IndexFiles, res.TempFiles)
		if !res.Applied {
			t.Row("", "nothing was changed; run again with --apply to remove them")
		}
	}}, c.out, false)
}

func (a *App) cachePin(ctx context.Context, args []string) (int, error) {
	var c cacheFlags
	f := a.flags("cache pin", "BUNDLE")
	c.register(f)
	pos, err := f.parse(args, 1)
	if err != nil {
		return 0, err
	}
	set, err := a.loadEvidence(ctx, pos[0], nil)
	if err != nil {
		return 0, err
	}
	s, err := a.openStore(&c)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	var digests []string
	for _, r := range set.Results {
		digests = append(digests, r.Digest)
		for _, art := range r.Report.Artifacts {
			digests = append(digests, art.ID)
		}
	}
	if err := s.Pin(set.Digest, digests); err != nil {
		return 0, err
	}
	a.progress("pinned %s; its files stay in the cache until you unpin it", set.Digest)
	return ExitOK, nil
}

func (a *App) cacheUnpin(args []string) (int, error) {
	var c cacheFlags
	f := a.flags("cache unpin", "DIGEST")
	c.register(f)
	pos, err := f.parse(args, 1)
	if err != nil {
		return 0, err
	}
	if !evidence.ValidDigest(pos[0]) {
		return 0, usagef("expected the sha256 digest that cache pin printed")
	}
	s, err := a.openStore(&c)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	if err := s.Unpin(pos[0]); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, usagef("%s is not pinned", pos[0])
		}
		return 0, err
	}
	a.progress("unpinned %s", pos[0])
	return ExitOK, nil
}

func (a *App) version(_ context.Context, args []string) (int, error) {
	var o outputFlags
	f := a.flags("version", "")
	o.register(f, "write the version information to this `file`")
	if _, err := f.parse(args, 0); err != nil {
		return 0, err
	}
	if err := o.check(); err != nil {
		return 0, err
	}
	info := version.Get()
	return ExitOK, a.emit(document{json: info, table: func(t *report.Table) {
		t.Row("VERSION", "moduleevidence %s", info.Version)
		t.Row("SCHEMA", "%s", evidence.SchemaVersion)
		t.Row("DETECTOR", "%s", config.DetectorName())
		t.Row("BUILD", "%s %s", info.Go, info.Platform)
		if info.Revision != "" {
			t.Row("SOURCE", "%s", info.Revision)
		}
	}}, o, false)
}
