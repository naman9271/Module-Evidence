package inspector

import (
	"context"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/bundle"
	"github.com/naman9271/Module-Evidence/internal/setup"
)

var (
	ErrBundleInvalid  = bundle.ErrInvalid
	ErrBundleTampered = bundle.ErrTamper
	ErrBundleLimit    = bundle.ErrLimit
)

type BundleOptions struct {
	Profile   evidence.Profile
	Directory bool
	Overwrite bool
}

type BundleInfo struct {
	Manifest *evidence.BundleManifest
	Digest   string
}

func (i *Inspector) WriteBundle(ctx context.Context, target string, results []*Result, attempts []evidence.Attempt, opts BundleOptions) (*BundleInfo, error) {
	inputs := make([]bundle.Input, 0, len(results))
	for _, r := range results {
		inputs = append(inputs, bundle.Input{Report: r.Report, Data: r.Data})
	}
	profile := opts.Profile
	if profile == "" {
		profile = evidence.ProfileMinimal
	}
	if i.cfg.Export.IncludeSourceArchives {
		profile = evidence.ProfileFull
	}
	m, digest, err := bundle.Write(ctx, target, inputs, attempts, i.store, bundle.Options{
		Profile: profile, IncludeLicenseText: i.cfg.Export.IncludeLicenseText, Directory: opts.Directory, Overwrite: opts.Overwrite,
	})
	if err != nil {
		return nil, err
	}
	return &BundleInfo{Manifest: m, Digest: digest}, nil
}

type VerifyOptions struct {
	Config      config.Config
	ManifestPin string
	Replay      bool
}

func VerifyBundle(ctx context.Context, path string, opts VerifyOptions) (*evidence.BundleVerification, error) {
	if err := opts.Config.Validate(); err != nil {
		return nil, err
	}
	b, err := bundle.Open(path, bundle.DefaultMaxTotal)
	if err != nil {
		return nil, err
	}
	defer b.Close()
	return bundle.Verify(ctx, b, bundle.VerifyOptions{
		ManifestPin: opts.ManifestPin,
		Replay:      opts.Replay,
		TrustRoot:   setup.SumDBRoot(opts.Config),
		Ceiling:     setup.ArchiveLimits(opts.Config),
	})
}

func ReadBundle(path string) (reports []*Result, manifest *evidence.BundleManifest, digest string, err error) {
	b, err := bundle.Open(path, bundle.DefaultMaxTotal)
	if err != nil {
		return nil, nil, "", err
	}
	defer b.Close()
	if len(b.Problems) > 0 {
		return nil, nil, "", &TamperError{Problems: b.Problems}
	}
	for _, in := range b.Reports {
		reports = append(reports, &Result{Report: in.Report, Data: in.Data, Digest: digestOf(in.Data)})
	}
	return reports, b.Manifest, b.ManifestDigest, nil
}

type TamperError struct{ Problems []string }

func (e *TamperError) Error() string {
	return bundle.ErrTamper.Error() + ": " + e.Problems[0]
}

func (e *TamperError) Unwrap() error { return bundle.ErrTamper }

func TrustedLogKeys(c config.Config) []string {
	return setup.SumDBRoot(c).KeyIDs()
}
