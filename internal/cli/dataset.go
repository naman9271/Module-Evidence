package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/dataset"
	"github.com/naman9271/Module-Evidence/internal/egress"
	"github.com/naman9271/Module-Evidence/internal/report"
)

func (a *App) dataset(ctx context.Context, args []string) (int, error) {
	if len(args) > 0 {
		switch args[0] {
		case "build":
			return a.datasetBuild(ctx, args[1:])
		case "validate":
			return a.datasetValidate(args[1:])
		}
	}
	return 0, usagef("expected: dataset build or dataset validate")
}

func (a *App) datasetBuild(ctx context.Context, args []string) (int, error) {
	var c collectFlags
	var b batchFlags
	var corpusPath, out, frozen, capture, corrections, license string
	f := a.flags("dataset build", "")
	c.register(f)
	f.StringVar(&corpusPath, "manifest", "", "corpus `file` with explicit module versions")
	f.StringVar(&out, "out", "", "new `directory` for the dataset")
	f.StringVar(&frozen, "evidence", "", "build from this existing evidence `bundle` without any network use")
	f.StringVar(&capture, "capture", "", "where to keep the evidence bundle of an online run (default: the --out name with .capture.bundle added)")
	f.StringVar(&corrections, "corrections", "", "corrections `file` (NDJSON) to publish with the dataset")
	f.StringVar(&license, "license", dataset.DefaultLicense, "SPDX `identifier` for the compilation")
	f.BoolVar(&b.resume, "resume", false, "reuse finished modules from an earlier run")
	if _, err := f.parse(args, 0); err != nil {
		return 0, err
	}
	if corpusPath == "" || out == "" {
		return 0, usagef("--manifest and --out are required")
	}
	if frozen != "" && capture != "" {
		return 0, usagef("--capture has no use together with --evidence")
	}
	var o outputFlags
	if err := o.checkTarget(out); err != nil {
		return 0, fmt.Errorf("%w: %s", os.ErrExist, out)
	}
	corpus, err := readFile(corpusPath)
	if err != nil {
		return 0, err
	}
	p, err := planCorpus(corpus)
	if err != nil {
		return 0, err
	}
	cfg, err := a.config(&c, f.set())
	if err != nil {
		return 0, err
	}
	private := &egress.Policy{PrivatePatterns: cfg.Network.PrivatePatterns}
	for _, r := range p.requests {
		if private.IsPrivate(r.Path) {
			return 0, fmt.Errorf("%w: a corpus entry matches a private pattern", dataset.ErrRights)
		}
	}
	in := dataset.Input{Corpus: corpus, License: license}
	if corrections != "" {
		if in.Corrections, err = readFile(corrections); err != nil {
			return 0, err
		}
	}
	if frozen == "" {
		if capture == "" {
			capture = out + ".capture.bundle"
		}
		if err := o.checkTarget(capture); err != nil {
			return 0, err
		}
		if err := a.capture(ctx, &c, p, capture, b, f.set()); err != nil {
			return 0, err
		}
		frozen = capture
	}
	set, err := a.loadEvidence(ctx, frozen, nil)
	if err != nil {
		return 0, err
	}
	in.Reports, in.Attempts, in.CaptureDigest = set.Reports(), set.Attempts, set.Digest
	built, err := dataset.Build(in)
	if err != nil {
		return 0, err
	}
	if err := built.Write(out); err != nil {
		return 0, err
	}
	n, q := built.Manifest.Counts, built.Manifest.Quality
	a.progress("wrote %s (manifest %s)", out, built.Digest)
	a.progress("%d attempted, %d complete, %d incomplete, %d rejected, %d claims, %d of %d comparable pairs disagree",
		n.Attempted, n.Complete, n.Incomplete, n.Rejected, n.Claims, q.SameScopeDisagreements, q.ComparablePairs)
	return verdict{integrity: n.Rejected > 0, incomplete: n.Incomplete > 0}.code(), nil
}

func (a *App) capture(ctx context.Context, c *collectFlags, p *plan, target string, b batchFlags, set map[string]bool) error {
	cfg, err := a.config(c, set)
	if err != nil {
		return err
	}
	i, err := a.open(ctx, c, cfg)
	if err != nil {
		return err
	}
	defer i.Close()
	statePath := target + ".progress.json"
	if c.noCache {
		statePath = ""
	}
	outcomes, err := a.runBatch(ctx, i, p, statePath, b)
	if err != nil {
		return err
	}
	for _, o := range outcomes {
		if o.Err != nil {
			return fmt.Errorf("%s@%s: %w", o.Request.Path, o.Request.Version, o.Err)
		}
	}
	if err := a.writeBundle(ctx, i, outcomes, nil, evidence.ProfileMinimal, false, outputFlags{out: target}); err != nil {
		return err
	}
	if statePath != "" {
		_ = os.Remove(statePath)
	}
	return nil
}

func (a *App) datasetValidate(args []string) (int, error) {
	var o outputFlags
	f := a.flags("dataset validate", "DIRECTORY")
	o.register(f, "write the manifest to this `file`")
	pos, err := f.parse(args, 1)
	if err != nil {
		return 0, err
	}
	if err := o.check(); err != nil {
		return 0, err
	}
	m, err := dataset.Validate(pos[0])
	if err != nil {
		return 0, err
	}
	doc := document{json: m, table: func(t *report.Table) {
		t.Row("DATASET", "%s %s is valid", m.Name, m.Version)
		t.Row("COVERAGE", "%d of %d module versions complete; %d incomplete, %d rejected", m.Quality.CoverageNumerator, m.Quality.CoverageDenominator, m.Counts.Incomplete, m.Counts.Rejected)
		t.Row("CLAIMS", "%d, %d with evidence listed in their record", m.Counts.Claims, m.Quality.ClaimsWithResolvableEvidence)
		t.Row("COMPARISON", "%d of %d comparable pairs disagree; %d scope differences, %d with insufficient evidence", m.Quality.SameScopeDisagreements, m.Quality.ComparablePairs, m.Quality.ScopeDifferences, m.Quality.InsufficientEvidence)
		t.Row("LICENSE", "%s", m.License)
	}}
	return ExitOK, a.emit(doc, o, a.useColor(false))
}
