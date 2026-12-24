package inspector

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"runtime"
	"time"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/egress"
	"github.com/naman9271/Module-Evidence/internal/fetch"
	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/integrity/gosum"
	"github.com/naman9271/Module-Evidence/internal/integrity/sumdb"
	"github.com/naman9271/Module-Evidence/internal/license"
	"github.com/naman9271/Module-Evidence/internal/setup"
	"github.com/naman9271/Module-Evidence/internal/store"
	"github.com/naman9271/Module-Evidence/internal/version"
)

var ErrInvalidModule = identity.ErrInvalid

type Options struct {
	Config          config.Config
	Offline         bool
	CacheDir        string
	Now             func() time.Time
	NewRunID        func() string
	RequestObserver func(url string, attempt int)
	RetryBackoff    time.Duration
}

type Inspector struct {
	opts        Options
	cfg         config.Config
	cfgDigest   string
	detector    license.Config
	detectorID  string
	policy      *egress.Policy
	client      *fetch.Client
	store       *store.Store
	sumdb       *sumdb.Client
	sumdbRoot   sumdb.TrustRoot
	metaTimeout time.Duration
	zipTimeout  time.Duration
}

func New(ctx context.Context, opts Options) (*Inspector, error) {
	if err := opts.Config.Validate(); err != nil {
		return nil, err
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.NewRunID == nil {
		opts.NewRunID = randomID
	}
	i := &Inspector{
		opts:        opts,
		cfg:         opts.Config,
		detector:    setup.Detector(opts.Config),
		policy:      setup.Egress(opts.Config, opts.Offline),
		sumdbRoot:   setup.SumDBRoot(opts.Config),
		metaTimeout: time.Duration(opts.Config.Network.TimeoutSeconds) * time.Second,
		zipTimeout:  time.Duration(opts.Config.Network.ArchiveTimeoutSeconds) * time.Second,
	}
	var err error
	if i.cfgDigest, err = opts.Config.Digest(); err != nil {
		return nil, err
	}
	if i.detectorID, err = i.detector.Digest(); err != nil {
		return nil, err
	}
	i.client = fetch.New(fetch.Options{
		Policy:            i.policy,
		Attempts:          i.cfg.Network.Attempts,
		PerHost:           i.cfg.Network.ConnectionsPerHost,
		RequestsPerSecond: float64(i.cfg.Network.RequestsPerSecondPerHost),
		UserAgent:         i.cfg.Network.UserAgent,
		BaseBackoff:       opts.RetryBackoff,
		Now:               opts.Now,
		Observer:          opts.RequestObserver,
	})
	if opts.CacheDir == "" {
		i.store, err = store.OpenTemporary()
	} else {
		i.store, err = store.Open(opts.CacheDir, i.cfg.Limits.CacheBytes)
	}
	if err != nil {
		return nil, err
	}
	i.sumdb, err = sumdb.New(ctx, sumdb.Config{
		Root: i.sumdbRoot, Fetch: i.client, CacheDir: i.store.SumDBDir(), Timeout: i.metaTimeout, Now: opts.Now,
	})
	if err != nil {
		i.store.Close()
		return nil, err
	}
	return i, nil
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (i *Inspector) Close() error {
	i.client.Close()
	return i.store.Close()
}

func (i *Inspector) lookup(ctx context.Context, ref identity.Ref, proof bool) (sumdb.Record, error) {
	done := make(chan sumdb.Record, 1)
	go func() {
		if proof {
			done <- i.sumdb.LookupWithProof(ctx, ref)
		} else {
			done <- i.sumdb.Lookup(ref)
		}
	}()
	select {
	case rec := <-done:
		return rec, nil
	case <-ctx.Done():
		return sumdb.Record{}, ctx.Err()
	}
}

func (i *Inspector) detectorInfo() evidence.Detector {
	d := i.detector
	return evidence.Detector{
		ID: d.Detector, Version: d.DetectorVersion, CandidateRulesVersion: d.CandidateRulesVersion,
		HeaderScanVersion: d.HeaderScanVersion, SPDXListVersion: d.SPDXListVersion, ConfigDigest: i.detectorID,
		MinCoverageBP: d.MinCoverageBP, MaxFileBytes: d.MaxFileBytes, MaxCandidates: d.MaxCandidates,
		SourceHeaders: d.SourceHeaders, MaxHeaderFiles: d.MaxHeaderFiles, HeaderBytes: d.HeaderBytes,
	}
}

func (i *Inspector) limits() evidence.Limits {
	return evidence.Limits{
		MaxZipBytes:          i.cfg.Limits.MaxZipBytes,
		MaxUncompressedBytes: i.cfg.Limits.MaxUncompressedBytes,
		MaxZipEntries:        i.cfg.Limits.MaxZipEntries,
		MaxMetadataBytes:     i.cfg.Limits.MaxMetadataBytes,
		MetadataTimeoutMS:    i.metaTimeout.Milliseconds(),
		ArchiveTimeoutMS:     i.zipTimeout.Milliseconds(),
	}
}

func (i *Inspector) newRun(baseline string) evidence.Run {
	mode := evidence.ModeOnline
	if i.opts.Offline {
		mode = evidence.ModeOffline
	}
	return evidence.Run{
		ID:             i.opts.NewRunID(),
		ToolVersion:    version.Tool,
		GoVersion:      runtime.Version(),
		Mode:           mode,
		StartedAt:      i.opts.Now().UTC(),
		ConfigDigest:   i.cfgDigest,
		BaselineDigest: baseline,
		Limits:         i.limits(),
		Detector:       i.detectorInfo(),
	}
}

type Baseline struct {
	inner *gosum.Baseline
}

func LoadGoSum(path string) (*Baseline, error) {
	b, err := gosum.Load(path)
	if err != nil {
		return nil, err
	}
	return &Baseline{inner: b}, nil
}

func (b *Baseline) Digest() string { return b.inner.Digest }

func (b *Baseline) IgnoredLines() int { return b.inner.Ignored }

func (b *Baseline) Pins(path, version string) (zip, mod []string) {
	p := b.inner.Lookup(identity.Ref{Path: path, Version: version})
	return p.Zip, p.Mod
}
