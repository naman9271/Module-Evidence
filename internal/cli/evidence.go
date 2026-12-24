package cli

import (
	"context"
	"os"
	"path/filepath"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/atomicfile"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/report"
	"github.com/naman9271/Module-Evidence/schema"
)

func loadConfig(path string) (config.Config, error) {
	if path == "" {
		return config.Default(), nil
	}
	return config.Load(path)
}

func (a *App) verify(ctx context.Context, args []string) (int, error) {
	var o outputFlags
	var cfgPath, pin string
	var replay, offline, noColor bool
	f := a.flags("verify", "BUNDLE")
	f.StringVar(&cfgPath, "config", "", "configuration `file` with limits and the trusted log keys")
	f.StringVar(&pin, "manifest-pin", "", "expected manifest `digest`, received separately")
	f.BoolVar(&replay, "replay", false, "recompute hashes and licence findings from the embedded files")
	f.BoolVar(&offline, "offline", true, "verification never uses the network; accepted for clarity")
	f.BoolVar(&noColor, "no-color", false, "plain output without terminal styling")
	o.register(f, "write the result to this `file`")
	pos, err := f.parse(args, 1)
	if err != nil {
		return 0, err
	}
	if !offline {
		return 0, usagef("verify is always offline")
	}
	if err := o.check(); err != nil {
		return 0, err
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return 0, err
	}
	if pin != "" && !evidence.ValidDigest(pin) {
		return 0, usagef("--manifest-pin must be a sha256 digest")
	}
	v, err := inspector.VerifyBundle(ctx, pos[0], inspector.VerifyOptions{Config: cfg, ManifestPin: pin, Replay: replay})
	if err != nil {
		return 0, err
	}
	doc := document{json: v, table: func(t *report.Table) { t.Verification(v) }}
	if err := a.emit(doc, o, a.useColor(noColor)); err != nil {
		return 0, err
	}
	switch {
	case !v.Passed:
		return ExitIntegrity, nil
	case replay && v.AchievedLevel != evidence.L2 && v.AchievedLevel != evidence.L3:
		a.progress("replay was requested but not every report could be recomputed")
		return ExitIncomplete, nil
	}
	return ExitOK, nil
}

func (a *App) diff(ctx context.Context, args []string) (int, error) {
	var o outputFlags
	var exitCode, noColor bool
	f := a.flags("diff", "BEFORE AFTER")
	f.BoolVar(&exitCode, "exit-code", false, "exit with code 3 when there are substantive changes")
	f.BoolVar(&noColor, "no-color", false, "plain output without terminal styling")
	o.register(f, "write the result to this `file`")
	pos, err := f.parse(args, 2)
	if err != nil {
		return 0, err
	}
	if err := o.check(); err != nil {
		return 0, err
	}
	before, err := a.loadEvidence(ctx, pos[0], nil)
	if err != nil {
		return 0, err
	}
	after, err := a.loadEvidence(ctx, pos[1], nil)
	if err != nil {
		return 0, err
	}
	d := inspector.Diff(before, after)
	doc := document{json: d, table: func(t *report.Table) { t.Diff(d) }}
	if err := a.emit(doc, o, a.useColor(noColor)); err != nil {
		return 0, err
	}
	if exitCode && d.Summary.Substantive {
		return ExitPolicy, nil
	}
	return ExitOK, nil
}

func (a *App) policy(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 || args[0] != "check" {
		return 0, usagef("expected: policy check EVIDENCE --policy FILE")
	}
	var o outputFlags
	var policyPath, baselinePath string
	var strict, noColor bool
	f := a.flags("policy check", "EVIDENCE")
	f.StringVar(&policyPath, "policy", "", "policy `file` (YAML); the built-in default-v1 is used without it")
	f.BoolVar(&strict, "strict", false, "apply the built-in strict-integrity-v1 rules on top")
	f.StringVar(&baselinePath, "baseline", "", "evidence `file` whose findings are already accepted")
	f.BoolVar(&noColor, "no-color", false, "plain output without terminal styling")
	o.register(f, "write the result to this `file`")
	pos, err := f.parse(args[1:], 1)
	if err != nil {
		return 0, err
	}
	if err := o.check(); err != nil {
		return 0, err
	}
	cfg, err := loadConfig(policyPath)
	if err != nil {
		return 0, err
	}
	if strict {
		cfg = cfg.WithStrictIntegrity()
	}
	var verify *inspector.VerifyOptions
	if cfg.Verification.RequireOfflineReplay {
		verify = &inspector.VerifyOptions{Config: cfg, Replay: true}
	}
	set, err := a.loadEvidence(ctx, pos[0], verify)
	if err != nil {
		return 0, err
	}
	opts := inspector.PolicyOptions{Now: a.Now()}
	if baselinePath != "" {
		base, err := a.loadEvidence(ctx, baselinePath, nil)
		if err != nil {
			return 0, err
		}
		opts.Baseline = &base
	}
	p, err := inspector.EvaluatePolicy(set, cfg, opts)
	if err != nil {
		return 0, err
	}
	doc := document{json: p, table: func(t *report.Table) { t.Policy(p) }}
	if err := a.emit(doc, o, a.useColor(noColor)); err != nil {
		return 0, err
	}
	var v verdict
	v.addPolicy(p)
	return v.code(), nil
}

func (a *App) enrich(ctx context.Context, args []string) (int, error) {
	var out, sidecar, from string
	var force, only bool
	f := a.flags("enrich", "BOM")
	f.StringVar(&from, "evidence", "", "evidence bundle or report `file`")
	f.StringVar(&out, "out", "", "write the enriched CycloneDX `file`")
	f.StringVar(&sidecar, "sidecar", "", "write the sidecar to this `file` (default: the --out name with .evidence.json added)")
	f.BoolVar(&only, "sidecar-only", false, "leave the BOM alone and write only the sidecar to --out")
	f.BoolVar(&force, "force", false, "replace existing output files")
	pos, err := f.parse(args, 1)
	if err != nil {
		return 0, err
	}
	if from == "" || out == "" {
		return 0, usagef("--evidence and --out are required")
	}
	if only {
		if sidecar != "" {
			return 0, usagef("with --sidecar-only the sidecar is written to --out")
		}
		sidecar = out
	} else if sidecar == "" {
		sidecar = out + ".evidence.json"
	}
	o := outputFlags{force: force}
	for _, path := range []string{out, sidecar} {
		if err := o.checkTarget(path); err != nil {
			return 0, err
		}
		if same(path, pos[0]) || same(path, from) {
			return 0, usagef("the output would overwrite an input file")
		}
	}
	if !only && same(out, sidecar) {
		return 0, usagef("--out and --sidecar name the same file")
	}
	bom, err := readFile(pos[0])
	if err != nil {
		return 0, err
	}
	set, err := a.loadEvidence(ctx, from, nil)
	if err != nil {
		return 0, err
	}
	e, err := inspector.Enrich(bom, set, inspector.EnrichOptions{SidecarName: filepath.Base(sidecar), SidecarOnly: only})
	if err != nil {
		return 0, err
	}
	if err := atomicfile.Write(sidecar, e.SidecarData, force); err != nil {
		return 0, err
	}
	a.progress("wrote %s (%s)", sidecar, jsonx.Digest(e.SidecarData))
	if !only {
		if err := atomicfile.Write(out, e.BOM, force); err != nil {
			return 0, err
		}
		a.progress("wrote %s (%s)", out, jsonx.Digest(e.BOM))
	}
	conflicts := 0
	for _, c := range e.Sidecar.Components {
		for _, text := range c.FieldConflicts {
			conflicts++
			a.progress("%s: %s", c.Module.String(), text)
		}
	}
	a.progress("%d components matched, %d not matched, %d reports without a component, %d field conflicts",
		len(e.Sidecar.Components), len(e.Sidecar.UnmatchedComponents), len(e.Sidecar.UnmatchedReports), conflicts)
	return ExitOK, nil
}

func same(a, b string) bool {
	x, errX := os.Stat(a)
	y, errY := os.Stat(b)
	if errX == nil && errY == nil {
		return os.SameFile(x, y)
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

func (a *App) schema(_ context.Context, args []string) (int, error) {
	f := a.flags("schema", "NAME")
	names, err := schema.Names()
	if err != nil {
		return 0, err
	}
	pos, err := f.parse(args, 1)
	if err != nil {
		if len(args) == 0 {
			for _, n := range names {
				a.progress("%s", n)
			}
		}
		return 0, err
	}
	data, err := schema.Raw(pos[0])
	if err != nil {
		return 0, usagef("no schema named %q", pos[0])
	}
	_, err = a.Stdout.Write(data)
	return ExitOK, err
}
