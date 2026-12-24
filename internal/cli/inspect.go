package cli

import (
	"context"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/egress"
	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/report"
)

type inspectFlags struct {
	goSum      string
	zip        string
	mod        string
	info       string
	assertions list
	bundle     string
	directory  bool
}

func (x *inspectFlags) register(f *flags) {
	f.StringVar(&x.goSum, "go-sum", "", "compare hashes with this trusted go.sum `file`")
	f.StringVar(&x.zip, "zip", "", "use this local module zip `file` instead of downloading it")
	f.StringVar(&x.mod, "mod", "", "use this local go.mod `file` instead of downloading it")
	f.StringVar(&x.info, "info", "", "use this local .info `file` instead of downloading it")
	f.Var(&x.assertions, "assertions", "add licence statements from this JSON `file`; repeatable")
	f.StringVar(&x.bundle, "bundle", "", "write an evidence bundle to --out: minimal or full")
	f.BoolVar(&x.directory, "directory", false, "write the bundle as a directory instead of a tar file")
}

func profile(name string) (evidence.Profile, error) {
	switch p := evidence.Profile(name); p {
	case evidence.ProfileMinimal, evidence.ProfileFull:
		return p, nil
	}
	return "", usagef("unknown bundle profile %q, want minimal or full", name)
}

func (x *inspectFlags) request(ref identity.Ref) (inspector.Request, *inspector.Baseline, error) {
	req := inspector.Request{Path: ref.Path, Version: ref.Version, ZipFile: x.zip, ModFile: x.mod, InfoFile: x.info}
	for _, path := range x.assertions {
		data, err := readFile(path)
		if err != nil {
			return req, nil, err
		}
		req.Assertions = append(req.Assertions, data)
	}
	if x.goSum == "" {
		return req, nil, nil
	}
	baseline, err := inspector.LoadGoSum(x.goSum)
	if err != nil {
		return req, nil, usageError{err}
	}
	req.ZipPins, req.ModPins = baseline.Pins(ref.Path, ref.Version)
	req.BaselineDigest = baseline.Digest()
	return req, baseline, nil
}

func (a *App) open(ctx context.Context, c *collectFlags, cfg config.Config) (*inspector.Inspector, error) {
	dir, err := a.cachePath(c.cacheDir, c.noCache)
	if err != nil {
		return nil, err
	}
	opts := inspector.Options{Config: cfg, Offline: c.offline, CacheDir: dir, Now: a.Now}
	if a.Tune != nil {
		a.Tune(&opts)
	}
	return inspector.New(ctx, opts)
}

func (a *App) inspect(ctx context.Context, args []string) (int, error) {
	var c collectFlags
	var x inspectFlags
	var o outputFlags
	f := a.flags("inspect", "MODULE@VERSION")
	c.register(f)
	x.register(f)
	o.register(f, "write the report, or the bundle with --bundle, to this `file`")
	pos, err := f.parse(args, 1)
	if err != nil {
		return 0, err
	}
	ref, err := identity.Parse(pos[0])
	if err != nil {
		return 0, err
	}
	if err := o.check(); err != nil {
		return 0, err
	}
	var kind evidence.Profile
	if x.bundle != "" {
		if kind, err = profile(x.bundle); err != nil {
			return 0, err
		}
		if o.out == "" {
			return 0, usagef("--bundle needs --out")
		}
	} else if x.directory {
		return 0, usagef("--directory needs --bundle")
	}
	cfg, err := a.config(&c, f.set())
	if err != nil {
		return 0, err
	}
	req, baseline, err := x.request(ref)
	if err != nil {
		return 0, err
	}
	private := &egress.Policy{PrivatePatterns: cfg.Network.PrivatePatterns}
	if private.IsPrivate(ref.Path) && x.zip == "" && x.mod == "" {
		return 0, usagef("%s matches a private pattern, so nothing was requested; pass --zip and --mod to inspect local files", ref.Path)
	}
	if baseline != nil && baseline.IgnoredLines() > 0 {
		a.progress("warning: %d lines of the go.sum file are not valid module versions and were ignored", baseline.IgnoredLines())
	}
	i, err := a.open(ctx, &c, cfg)
	if err != nil {
		return 0, err
	}
	defer i.Close()
	if !c.offline {
		a.progress("collecting %s", ref.String())
	}
	res, err := i.Inspect(ctx, req)
	if err != nil {
		return 0, err
	}
	set := inspector.EvidenceSet{Digest: res.Digest, Results: []*inspector.Result{res}, ReplayLevel: replayable(res.Report)}
	verdictResult, err := inspector.EvaluatePolicy(set, cfg, inspector.PolicyOptions{Now: a.Now()})
	if err != nil {
		return 0, err
	}
	if kind != "" {
		if err := a.writeBundle(ctx, i, []inspector.Outcome{{Request: req, Result: res}}, nil, kind, x.directory, o); err != nil {
			return 0, err
		}
		o.out = ""
	}
	doc := document{json: res.Report, raw: res.Data, table: func(t *report.Table) {
		t.Module(res.Report, res.Digest)
		t.Policy(verdictResult)
	}}
	if err := a.emit(doc, o, a.useColor(c.noColor)); err != nil {
		return 0, err
	}
	if o.out != "" || o.format == "json" || o.format == "jsonl" {
		a.policySummary(verdictResult)
	}
	v := verdict{incomplete: res.Report.Run.Completion == evidence.Incomplete, integrity: res.IntegrityFailure()}
	v.addPolicy(verdictResult)
	return v.code(), nil
}

func replayable(r *evidence.Report) evidence.ReplayLevel {
	zip, mod := false, false
	for _, a := range r.Artifacts {
		zip = zip || a.Kind == evidence.ArtifactZip && a.Disposition == evidence.DispositionStored
		mod = mod || a.Kind == evidence.ArtifactMod && a.Disposition == evidence.DispositionStored
	}
	if zip && mod {
		return evidence.L2
	}
	return evidence.L0
}

func (a *App) policySummary(p *evidence.PolicyResult) {
	open := 0
	for _, f := range p.Findings {
		if f.State == evidence.FindingOpen {
			open++
		}
	}
	a.progress("policy %s: %s, %d open findings", p.PolicyName, string(p.Outcome), open)
}

func (a *App) writeBundle(ctx context.Context, i *inspector.Inspector, outcomes []inspector.Outcome, extra []evidence.Attempt, kind evidence.Profile, directory bool, o outputFlags) error {
	var results []*inspector.Result
	attempts := extra
	for _, x := range outcomes {
		if x.Err == nil {
			results = append(results, x.Result)
		}
		attempts = append(attempts, x.Attempt())
	}
	info, err := i.WriteBundle(ctx, o.out, results, attempts, inspector.BundleOptions{Profile: kind, Directory: directory, Overwrite: o.force})
	if err != nil {
		return err
	}
	a.progress("wrote %s (%s profile, replay level %s)", o.out, string(info.Manifest.Profile), string(info.Manifest.ReplayLevel))
	a.progress("manifest digest %s", info.Digest)
	if info.Manifest.Profile == evidence.ProfileFull {
		a.progress("the bundle contains third-party files; check their licences before you share it")
	}
	return nil
}
