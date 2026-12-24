package diff

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/version"
)

type Side struct {
	Digest  string
	Reports []*evidence.Report
}

func Compare(before, after Side) *evidence.Diff {
	d := &evidence.Diff{
		SchemaVersion: evidence.SchemaVersion, Kind: evidence.KindDiff, ToolVersion: version.Tool,
		Before: before.Digest, After: after.Digest,
		Added: []string{}, Removed: []string{}, Changed: []evidence.ModuleDiff{}, PolicyChanges: policyChanges(before.Reports, after.Reports),
	}
	old, cur := group(before.Reports), group(after.Reports)
	paths := make([]string, 0, len(old)+len(cur))
	for p := range old {
		paths = append(paths, p)
	}
	for p := range cur {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for _, p := range slices.Compact(paths) {
		addPath(d, old[p], cur[p])
	}
	d.Summary = evidence.DiffSummary{Added: len(d.Added), Removed: len(d.Removed), Changed: len(d.Changed)}
	d.Summary.Substantive = len(d.Added)+len(d.Removed) > 0
	for _, m := range d.Changed {
		if m.VersionChanged || len(m.Substantive)+len(m.Assurance)+len(m.NewUnresolved)+len(m.Resolved) > 0 {
			d.Summary.Substantive = true
		}
	}
	return d
}

func group(reports []*evidence.Report) map[string][]*evidence.Report {
	out := make(map[string][]*evidence.Report)
	for _, r := range reports {
		out[r.Module.Path] = append(out[r.Module.Path], r)
	}
	for _, list := range out {
		slices.SortFunc(list, func(a, b *evidence.Report) int { return strings.Compare(a.Module.Version, b.Module.Version) })
	}
	return out
}

func addPath(d *evidence.Diff, old, cur []*evidence.Report) {
	if len(old) == 1 && len(cur) == 1 {
		addPair(d, old[0], cur[0])
		return
	}
	for _, a := range old {
		if b := find(cur, a.Module.Version); b != nil {
			addPair(d, a, b)
		} else {
			d.Removed = append(d.Removed, a.Module.String())
		}
	}
	for _, b := range cur {
		if find(old, b.Module.Version) == nil {
			d.Added = append(d.Added, b.Module.String())
		}
	}
}

func find(list []*evidence.Report, version string) *evidence.Report {
	for _, r := range list {
		if r.Module.Version == version {
			return r
		}
	}
	return nil
}

func addPair(d *evidence.Diff, a, b *evidence.Report) {
	m := evidence.ModuleDiff{
		Path: a.Module.Path, BeforeVersion: a.Module.Version, AfterVersion: b.Module.Version, VersionChanged: a.Module.Version != b.Module.Version,
		Substantive: []evidence.ClaimChange{}, Assurance: assuranceChanges(a, b), Observational: observational(a, b),
	}
	m.Substantive = append(m.Substantive, claimChanges(a, b, m.VersionChanged)...)
	was, is := unresolved(a), unresolved(b)
	m.NewUnresolved = minus(is, was)
	m.Resolved = minus(was, is)
	if !m.VersionChanged && len(m.Substantive)+len(m.Assurance)+len(m.NewUnresolved)+len(m.Resolved)+len(m.Observational) == 0 {
		d.Unchanged++
		return
	}
	d.Changed = append(d.Changed, m)
}

func minus(a, b []string) []string {
	out := []string{}
	for _, s := range a {
		if !slices.Contains(b, s) {
			out = append(out, s)
		}
	}
	return out
}

type key struct {
	predicate evidence.Predicate
	kind      evidence.ScopeKind
	path      string
	revision  string
	source    string
	origin    evidence.ArtifactKind
}

type entry struct {
	scope  evidence.Scope
	values []evidence.ClaimValue
}

func index(r *evidence.Report, versionChanged bool) map[key]*entry {
	out := make(map[key]*entry)
	for _, c := range r.Claims {
		value, ok := comparable(c, versionChanged)
		if !ok {
			continue
		}
		scope := c.Scope
		scope.ControllingVersion = ""
		k := key{predicate: c.Predicate, kind: scope.Kind, path: scope.Path, revision: scope.Repository + scope.Revision, source: c.Source.ID, origin: originOf(c)}
		if out[k] == nil {
			out[k] = &entry{scope: scope}
		}
		out[k].values = append(out[k].values, value)
	}
	return out
}

func comparable(c evidence.Claim, versionChanged bool) (evidence.ClaimValue, bool) {
	v := c.Value
	switch c.Predicate {
	case evidence.PredicateZipHash, evidence.PredicateModHash:
		return v, !versionChanged
	case evidence.PredicateOrigin:
		if versionChanged {
			v.Revision, v.RefName = "", ""
		}
	case evidence.PredicateLicenseDetected:
		v.Matches, v.CoverageBP = nil, nil
	case evidence.PredicateFilePresent:
		if len(c.Evidence) == 1 {
			v.Files = []evidence.FileRef{{Path: c.Scope.Path, Digest: c.Evidence[0]}}
		}
	case evidence.PredicateLicenseDeclared:
		v.Files = nil
	}
	return v, true
}

func claimChanges(a, b *evidence.Report, versionChanged bool) []evidence.ClaimChange {
	before, after := index(a, versionChanged), index(b, versionChanged)
	keys := make([]key, 0, len(before)+len(after))
	for k := range before {
		keys = append(keys, k)
	}
	for k := range after {
		if before[k] == nil {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(x, y key) int { return strings.Compare(fmt.Sprint(x), fmt.Sprint(y)) })
	var out []evidence.ClaimChange
	for _, k := range keys {
		x, y := before[k], after[k]
		if x != nil && y != nil && reflect.DeepEqual(x.values, y.values) {
			continue
		}
		if x == nil && !consulted(a, k.origin) || y == nil && !consulted(b, k.origin) {
			continue
		}
		change := evidence.ClaimChange{Predicate: k.predicate, Source: k.source}
		if x != nil {
			change.Scope, change.Before = x.scope, x.values
		}
		if y != nil {
			change.Scope, change.After = y.scope, y.values
		}
		out = append(out, change)
	}
	return out
}

func originOf(c evidence.Claim) evidence.ArtifactKind {
	switch {
	case c.Source.Kind == evidence.SourceDepsDev:
		return evidence.ArtifactDepsDev
	case c.Source.Kind == evidence.SourceUserDocument:
		return evidence.ArtifactAssertions
	}
	switch c.Predicate {
	case evidence.PredicateRetraction, evidence.PredicateDeprecation:
		return evidence.ArtifactLatestMod
	case evidence.PredicateOrigin:
		return evidence.ArtifactInfo
	case evidence.PredicateModHash, evidence.PredicateManifestSynthetic:
		return evidence.ArtifactMod
	}
	return evidence.ArtifactZip
}

func consulted(r *evidence.Report, kind evidence.ArtifactKind) bool {
	if r.Run.Completion == evidence.Rejected || kind == evidence.ArtifactZip && r.Assurance.ZipStructure != string(evidence.StatusValid) {
		return false
	}
	return artifact(r, kind) != ""
}

func sources(r *evidence.Report) string {
	var out []string
	for _, kind := range []evidence.ArtifactKind{evidence.ArtifactZip, evidence.ArtifactMod, evidence.ArtifactInfo, evidence.ArtifactDepsDev, evidence.ArtifactLatestMod, evidence.ArtifactAssertions} {
		if consulted(r, kind) {
			out = append(out, string(kind))
		}
	}
	return strings.Join(out, ", ")
}

func assuranceChanges(a, b *evidence.Report) []evidence.FieldChange {
	x, y := a.Assurance, b.Assurance
	return changes([][3]string{
		{"completion", string(a.Run.Completion), string(b.Run.Completion)},
		{"bytes", x.Bytes, y.Bytes},
		{"zip_structure", x.ZipStructure, y.ZipStructure},
		{"zip_vs_baseline", x.ZipVsBaseline, y.ZipVsBaseline},
		{"mod_vs_baseline", x.ModVsBaseline, y.ModVsBaseline},
		{"zip_vs_sumdb", x.ZipVsSumDB, y.ZipVsSumDB},
		{"mod_vs_sumdb", x.ModVsSumDB, y.ModVsSumDB},
		{"source_origin", x.SourceOrigin, y.SourceOrigin},
		{"license_evidence", x.LicenseEvidence, y.LicenseEvidence},
	})
}

func changes(list [][3]string) []evidence.FieldChange {
	out := []evidence.FieldChange{}
	for _, c := range list {
		if c[1] != c[2] {
			out = append(out, evidence.FieldChange{Field: c[0], Before: c[1], After: c[2]})
		}
	}
	return out
}

func observational(a, b *evidence.Report) []evidence.FieldChange {
	return changes([][3]string{
		{"collected_at", a.Run.StartedAt.Format("2006-01-02T15:04:05Z"), b.Run.StartedAt.Format("2006-01-02T15:04:05Z")},
		{"inputs_available", sources(a), sources(b)},
		{"controlling_version", controlling(a), controlling(b)},
		{"external_response", artifact(a, evidence.ArtifactDepsDev), artifact(b, evidence.ArtifactDepsDev)},
		{"log_tree_size", treeSize(a), treeSize(b)},
	})
}

func controlling(r *evidence.Report) string {
	for _, c := range r.Claims {
		if c.Scope.ControllingVersion != "" {
			return c.Scope.ControllingVersion
		}
	}
	return ""
}

func artifact(r *evidence.Report, kind evidence.ArtifactKind) string {
	for _, a := range r.Artifacts {
		if a.Kind == kind {
			return a.ID
		}
	}
	return ""
}

func treeSize(r *evidence.Report) string {
	for _, v := range r.Verifications {
		if v.Checkpoint != nil {
			return strconv.FormatInt(v.Checkpoint.TreeSize, 10)
		}
	}
	return ""
}

func unresolved(r *evidence.Report) []string {
	out := []string{}
	if r.Assurance.LicenseEvidence != "detected" {
		out = append(out, "license evidence is "+r.Assurance.LicenseEvidence)
	}
	for _, c := range r.Comparisons {
		if c.Status == evidence.Disagreement {
			out = append(out, c.Topic+" disagreement: "+c.Rationale)
		}
	}
	for _, c := range r.Run.IncompleteCause {
		out = append(out, "incomplete: "+c)
	}
	for _, c := range r.Claims {
		if c.Value.Status == "retracted" || c.Value.Status == "deprecated" {
			out = append(out, c.Value.Status)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func policyChanges(before, after []*evidence.Report) []evidence.FieldChange {
	collect := func(reports []*evidence.Report, field func(*evidence.Report) string) string {
		var out []string
		for _, r := range reports {
			out = append(out, field(r))
		}
		slices.Sort(out)
		return strings.Join(slices.Compact(out), ",")
	}
	if len(before) == 0 || len(after) == 0 {
		return []evidence.FieldChange{}
	}
	var list [][3]string
	for name, field := range map[string]func(*evidence.Report) string{
		"config_digest":   func(r *evidence.Report) string { return r.Run.ConfigDigest },
		"detector":        func(r *evidence.Report) string { return r.Run.Detector.ID + "@" + r.Run.Detector.Version },
		"detector_config": func(r *evidence.Report) string { return r.Run.Detector.ConfigDigest },
		"tool_version":    func(r *evidence.Report) string { return r.Run.ToolVersion },
	} {
		list = append(list, [3]string{name, collect(before, field), collect(after, field)})
	}
	slices.SortFunc(list, func(a, b [3]string) int { return strings.Compare(a[0], b[0]) })
	return changes(list)
}
