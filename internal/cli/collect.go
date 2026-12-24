package cli

import (
	"context"
	"errors"
	"os"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/atomicfile"
	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/report"
)

func (a *App) inventory(_ context.Context, args []string) (int, error) {
	var o outputFlags
	var input, goSum, scope, goVersion string
	var noColor bool
	f := a.flags("inventory", "")
	f.StringVar(&input, "input", "", "output of go list -m -json all; use - for standard input")
	f.StringVar(&goSum, "go-sum", "", "take expected hashes from this trusted go.sum `file`")
	f.StringVar(&scope, "scope", "", "how the list was made: module, workspace or vendor (default: worked out from the input)")
	f.StringVar(&goVersion, "go-version", "", "Go version that produced the list")
	f.BoolVar(&noColor, "no-color", false, "plain output without terminal styling")
	o.register(f, "write the inventory to this `file`")
	if _, err := f.parse(args, 0); err != nil {
		return 0, err
	}
	if input == "" {
		return 0, usagef("--input is required")
	}
	switch scope {
	case "", "module", "workspace", "vendor":
	default:
		return 0, usagef("unknown scope %q, want module, workspace or vendor", scope)
	}
	if err := o.check(); err != nil {
		return 0, err
	}
	opts := inspector.InventoryOptions{Scope: scope, GoVersion: goVersion, Now: a.Now()}
	if goSum != "" {
		var err error
		if opts.Baseline, err = inspector.LoadGoSum(goSum); err != nil {
			return 0, usageError{err}
		}
	}
	src := a.Stdin
	if input != "-" {
		file, err := os.Open(input)
		if err != nil {
			return 0, err
		}
		defer file.Close()
		src = file
	}
	inv, err := inspector.ReadInventory(src, opts)
	if err != nil {
		return 0, err
	}
	doc := document{json: inv, table: func(t *report.Table) { t.Inventory(inv) }}
	if err := a.emit(doc, o, a.useColor(noColor)); err != nil {
		return 0, err
	}
	if !inv.Complete {
		a.progress("some modules cannot be collected from a public source; the inventory says why")
		return ExitIncomplete, nil
	}
	return ExitOK, nil
}

type plan struct {
	digest   string
	requests []inspector.Request
	skipped  []evidence.Attempt
}

func planInventory(data []byte) (*plan, error) {
	inv, err := evidence.DecodeInventory(data)
	if err != nil {
		return nil, usageError{err}
	}
	p := &plan{digest: jsonx.Digest(data)}
	seen := make(map[identity.Ref]bool)
	for _, m := range inv.Modules {
		if m.Main {
			continue
		}
		if !m.Collectable {
			p.skipped = append(p.skipped, evidence.Attempt{Path: m.RequestedPath, Version: m.RequestedVersion, Status: evidence.Incomplete, Reason: m.Reason})
			continue
		}
		ref := identity.Ref{Path: m.EffectivePath, Version: m.EffectiveVersion}
		if seen[ref] {
			continue
		}
		seen[ref] = true
		p.requests = append(p.requests, inspector.Request{
			Path: ref.Path, Version: ref.Version, ZipPins: m.ZipPins, ModPins: m.ModPins, BaselineDigest: inv.BaselineDigest,
			Selection: &evidence.Selection{
				RequestedPath: m.RequestedPath, RequestedVersion: m.RequestedVersion, Replacement: m.Replacement,
				Scope: inv.Scope, Indirect: m.Indirect, InventoryDigest: p.digest,
			},
		})
	}
	return p, nil
}

func planCorpus(data []byte) (*plan, error) {
	c, err := evidence.DecodeCorpus(data)
	if err != nil {
		return nil, usageError{err}
	}
	p := &plan{digest: jsonx.Digest(data)}
	for _, m := range c.Modules {
		p.requests = append(p.requests, inspector.Request{Path: m.Path, Version: m.Version})
	}
	return p, nil
}

type resumeState struct {
	Input   string            `json:"input"`
	Reports map[string]string `json:"reports"`
}

func loadState(path, input string) (map[string]string, error) {
	data, err := readFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, usagef("there is no saved progress at %s", path)
	}
	if err != nil {
		return nil, err
	}
	var s resumeState
	if err := jsonx.DecodeStrict(data, jsonx.DefaultLimits, &s); err != nil {
		return nil, usagef("%s cannot be read: %v", path, err)
	}
	if s.Input != input {
		return nil, usagef("%s belongs to a different input file", path)
	}
	for _, digest := range s.Reports {
		if !evidence.ValidDigest(digest) {
			return nil, usagef("%s holds an invalid digest", path)
		}
	}
	return s.Reports, nil
}

type batchFlags struct {
	resume bool
}

func (a *App) runBatch(ctx context.Context, i *inspector.Inspector, p *plan, statePath string, b batchFlags) ([]inspector.Outcome, error) {
	saved := map[string]string{}
	if b.resume {
		var err error
		if saved, err = loadState(statePath, p.digest); err != nil {
			return nil, err
		}
	}
	state := resumeState{Input: p.digest, Reports: map[string]string{}}
	done := 0
	outcomes, err := i.InspectAll(ctx, p.requests, inspector.BatchOptions{Resume: saved, Done: func(o inspector.Outcome) {
		done++
		note := ""
		if o.Resumed {
			note = " (saved result)"
		}
		at := o.Attempt()
		a.progress("[%d/%d] %s@%s %s%s", done, len(p.requests), at.Path, at.Version, string(at.Status), note)
		if o.Err != nil {
			a.progress("  %s: %v", at.Reason, o.Err)
		}
		if at.Status != evidence.Complete || statePath == "" {
			return
		}
		state.Reports[at.Path+"@"+at.Version] = at.ReportDigest
		if err := saveState(statePath, state); err != nil {
			a.progress("warning: progress could not be saved: %s", err.Error())
		}
	}})
	if err != nil {
		if statePath != "" && len(state.Reports) > 0 {
			a.progress("interrupted; run the same command with --resume to continue")
		}
		return nil, err
	}
	return outcomes, nil
}

func saveState(path string, s resumeState) error {
	data, err := evidence.Encode(s)
	if err != nil {
		return err
	}
	return atomicfile.Write(path, data, true)
}

func summarize(outcomes []inspector.Outcome, skipped []evidence.Attempt) (verdict, []*inspector.Result, []evidence.Attempt) {
	v := verdict{incomplete: len(skipped) > 0}
	attempts := append([]evidence.Attempt{}, skipped...)
	var results []*inspector.Result
	for _, o := range outcomes {
		attempts = append(attempts, o.Attempt())
		if o.Err != nil {
			v.internal = true
			continue
		}
		results = append(results, o.Result)
		v.integrity = v.integrity || o.Result.IntegrityFailure()
		v.incomplete = v.incomplete || o.Result.Report.Run.Completion == evidence.Incomplete
	}
	return v, results, attempts
}

func (a *App) collect(ctx context.Context, args []string) (int, error) {
	var c collectFlags
	var o outputFlags
	var b batchFlags
	var invPath, corpusPath, bundleKind string
	var directory bool
	f := a.flags("collect", "")
	c.register(f)
	o.register(f, "write the evidence bundle to this `file`")
	f.StringVar(&invPath, "inventory", "", "inventory `file` made by the inventory command")
	f.StringVar(&corpusPath, "manifest", "", "corpus `file` with explicit module versions")
	f.StringVar(&bundleKind, "bundle", "minimal", "bundle profile: minimal or full")
	f.BoolVar(&directory, "directory", false, "write the bundle as a directory instead of a tar file")
	f.BoolVar(&b.resume, "resume", false, "reuse finished modules from an earlier run with the same input and output")
	if _, err := f.parse(args, 0); err != nil {
		return 0, err
	}
	if (invPath == "") == (corpusPath == "") {
		return 0, usagef("give exactly one of --inventory or --manifest")
	}
	if o.out == "" {
		return 0, usagef("--out is required")
	}
	if err := o.check(); err != nil {
		return 0, err
	}
	if b.resume && c.noCache {
		return 0, usagef("--resume needs the cache, so it cannot be used with --no-cache")
	}
	kind, err := profile(bundleKind)
	if err != nil {
		return 0, err
	}
	path, read := invPath, planInventory
	if corpusPath != "" {
		path, read = corpusPath, planCorpus
	}
	data, err := readFile(path)
	if err != nil {
		return 0, err
	}
	p, err := read(data)
	if err != nil {
		return 0, err
	}
	cfg, err := a.config(&c, f.set())
	if err != nil {
		return 0, err
	}
	i, err := a.open(ctx, &c, cfg)
	if err != nil {
		return 0, err
	}
	defer i.Close()
	statePath := o.out + ".progress.json"
	if c.noCache {
		statePath = ""
	}
	outcomes, err := a.runBatch(ctx, i, p, statePath, b)
	if err != nil {
		return 0, err
	}
	v, results, attempts := summarize(outcomes, p.skipped)
	if err := a.writeBundle(ctx, i, outcomes, p.skipped, kind, directory, o); err != nil {
		return 0, err
	}
	if !v.incomplete && !v.internal && statePath != "" {
		_ = os.Remove(statePath)
	}
	set := inspector.EvidenceSet{Digest: p.digest, Results: results, Attempts: attempts, ReplayLevel: evidence.L2}
	for _, r := range results {
		if replayable(r.Report) != evidence.L2 {
			set.ReplayLevel = evidence.L0
		}
	}
	result, err := inspector.EvaluatePolicy(set, cfg, inspector.PolicyOptions{Now: a.Now()})
	if err != nil {
		return 0, err
	}
	v.addPolicy(result)
	reports := set.Reports()
	lines := make([]any, 0, len(attempts))
	for _, at := range attempts {
		lines = append(lines, at)
	}
	format := o
	format.out = ""
	doc := document{json: attempts, lines: lines, table: func(t *report.Table) {
		t.Batch(reports, attempts)
	}}
	if err := a.emit(doc, format, a.useColor(c.noColor)); err != nil {
		return 0, err
	}
	a.policySummary(result)
	return v.code(), nil
}
