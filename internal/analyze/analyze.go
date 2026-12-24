package analyze

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/mod/modfile"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/acquire/depsdev"
	"github.com/naman9271/Module-Evidence/internal/archive"
	"github.com/naman9271/Module-Evidence/internal/claims"
	"github.com/naman9271/Module-Evidence/internal/egress"
	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/license"
	"github.com/naman9271/Module-Evidence/internal/lifecycle"
)

type Inputs struct {
	ZipPath     string
	ZipDigest   string
	ZipSize     int64
	Mod         []byte
	Info        []byte
	DepsDev     []byte
	VersionList []byte
	LatestMod   []byte
	Assertions  [][]byte
}

type Result struct {
	ZipStatus    evidence.Status
	ZipReason    string
	ZipLimit     bool
	ZipH1        string
	ModH1        string
	InfoStatus   evidence.Status
	InfoReason   string
	Manifest     evidence.Status
	ManifestNote string
	ModPath      evidence.Status
	ModPathNote  string

	Artifacts   []evidence.Artifact
	Claims      []evidence.Claim
	ClaimSource map[string]evidence.ArtifactKind
	Files       map[string][]byte

	Incomplete  []string
	Limitations []string
	Diagnostics []evidence.Diagnostic
}

type builder struct {
	ref     identity.Ref
	module  evidence.Module
	in      Inputs
	cfg     license.Config
	cfgID   string
	res     *Result
	archive *archive.Contents
	headed  int
}

func Module(ref identity.Ref) (evidence.Module, error) {
	purl, err := ref.PURL()
	if err != nil {
		return evidence.Module{}, err
	}
	return evidence.Module{Ecosystem: identity.Ecosystem, Path: ref.Path, Version: ref.Version, PURL: purl}, nil
}

func Run(ctx context.Context, ref identity.Ref, in Inputs, limits archive.Limits, cfg license.Config) (*Result, error) {
	m, err := Module(ref)
	if err != nil {
		return nil, err
	}
	cfgID, err := cfg.Digest()
	if err != nil {
		return nil, err
	}
	b := &builder{ref: ref, module: m, in: in, cfg: cfg, cfgID: cfgID, res: &Result{
		ZipStatus:   evidence.StatusNotChecked,
		InfoStatus:  evidence.StatusNotChecked,
		Manifest:    evidence.StatusNotChecked,
		ModPath:     evidence.StatusNotChecked,
		ClaimSource: make(map[string]evidence.ArtifactKind),
		Files:       make(map[string][]byte),
	}}
	limits.MaxCaptured = max(cfg.MaxFileBytes, 16<<20)
	for _, step := range []func(context.Context, archive.Limits) error{b.info, b.mod, b.zip, b.manifest, b.licenses, b.headers, b.external, b.lifecycle} {
		if err := step(ctx, limits); err != nil {
			return nil, err
		}
	}
	b.res.Claims = evidence.SortClaims(b.res.Claims)
	slices.Sort(b.res.Limitations)
	b.res.Limitations = slices.Compact(b.res.Limitations)
	return b.res, nil
}

func (b *builder) add(kind evidence.ArtifactKind, c evidence.Claim, err error) error {
	if err != nil {
		return err
	}
	if _, known := b.res.ClaimSource[c.ID]; known {
		return nil
	}
	b.res.Claims = append(b.res.Claims, c)
	b.res.ClaimSource[c.ID] = kind
	return nil
}

func (b *builder) artifact(kind evidence.ArtifactKind, data []byte, h1 string) string {
	id := jsonx.Digest(data)
	b.res.Artifacts = append(b.res.Artifacts, evidence.Artifact{
		ID: id, Kind: kind, SizeBytes: int64(len(data)), GoH1: h1, Disposition: evidence.DispositionStored,
	})
	return id
}

func (b *builder) diagnose(code string, severity evidence.Severity, format string, args ...any) {
	b.res.Diagnostics = append(b.res.Diagnostics, evidence.Diagnostic{Code: code, Severity: severity, Message: fmt.Sprintf(format, args...)})
}

type proxyInfo struct {
	Version string
	Origin  *struct {
		VCS    string
		URL    string
		Subdir string
		Hash   string
		Ref    string
	}
}

func (b *builder) info(context.Context, archive.Limits) error {
	if b.in.Info == nil {
		return nil
	}
	id := b.artifact(evidence.ArtifactInfo, b.in.Info, "")
	var info proxyInfo
	if err := json.Unmarshal(b.in.Info, &info); err != nil {
		b.res.InfoStatus, b.res.InfoReason = evidence.StatusInvalid, "version metadata is not valid JSON"
		return nil
	}
	if info.Version != b.ref.Version {
		b.res.InfoStatus = evidence.StatusMismatch
		b.res.InfoReason = fmt.Sprintf("version metadata names %q, requested %q", info.Version, b.ref.Version)
		return nil
	}
	b.res.InfoStatus = evidence.StatusMatch
	b.res.Limitations = append(b.res.Limitations, "info_metadata_unauthenticated")
	if o := info.Origin; o != nil && (o.URL != "" || o.Hash != "") {
		value := evidence.ClaimValue{VCS: o.VCS, Repository: cleanURL(o.URL), Revision: o.Hash, RefName: o.Ref, Subdirectory: o.Subdir}
		c, err := evidence.NewClaim(b.module, evidence.PredicateOrigin, evidence.Scope{Kind: evidence.ScopeModuleVersion}, value,
			evidence.ClaimSource{Kind: evidence.SourceModuleProxy, ID: "proxy .info origin"}, id)
		return b.add(evidence.ArtifactInfo, c, err)
	}
	return nil
}

func cleanURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return egress.Redact(u)
}

func (b *builder) hashClaim(kind evidence.ArtifactKind, predicate evidence.Predicate, scope evidence.ScopeKind, h1, id string) error {
	c, err := evidence.NewClaim(b.module, predicate, evidence.Scope{Kind: scope}, evidence.ClaimValue{GoH1: h1},
		evidence.ClaimSource{Kind: evidence.SourceModuleProxy, ID: "golang.org/x/mod/sumdb/dirhash", Version: "h1"}, id)
	return b.add(kind, c, err)
}

func (b *builder) mod(context.Context, archive.Limits) error {
	if b.in.Mod == nil {
		return nil
	}
	h1, err := archive.ModHash(b.in.Mod)
	if err != nil {
		return err
	}
	b.res.ModH1 = h1
	id := b.artifact(evidence.ArtifactMod, b.in.Mod, h1)
	declared := modfile.ModulePath(b.in.Mod)
	switch {
	case declared == "":
		b.res.ModPath, b.res.ModPathNote = evidence.StatusAbsent, "module directive missing or unreadable"
	case declared == b.ref.Path:
		b.res.ModPath = evidence.StatusMatch
	default:
		b.res.ModPath = evidence.StatusMismatch
		b.res.ModPathNote = fmt.Sprintf("go.mod declares %q; expected for forks used through replace, unusual otherwise", declared)
	}
	return b.hashClaim(evidence.ArtifactMod, evidence.PredicateModHash, evidence.ScopeManifest, h1, id)
}

func (b *builder) zip(ctx context.Context, limits archive.Limits) error {
	if b.in.ZipPath == "" {
		return nil
	}
	b.res.Artifacts = append(b.res.Artifacts, evidence.Artifact{
		ID: b.in.ZipDigest, Kind: evidence.ArtifactZip, SizeBytes: b.in.ZipSize, Disposition: evidence.DispositionStored,
	})
	contents, err := archive.Read(ctx, b.in.ZipPath, b.ref.Module(), limits, b.plan)
	switch {
	case errors.Is(err, archive.ErrLimit):
		b.res.ZipLimit = true
		b.res.ZipReason = err.Error()
		b.res.Incomplete = append(b.res.Incomplete, "zip_limit_exceeded")
		b.res.Limitations = append(b.res.Limitations, "zip_not_analysed_limit_exceeded")
		return nil
	case errors.Is(err, archive.ErrInvalid):
		b.res.ZipStatus = evidence.StatusInvalid
		b.res.ZipReason = err.Error()
		return nil
	case err != nil:
		return err
	}
	b.archive = contents
	b.res.ZipStatus = evidence.StatusValid
	b.res.ZipH1 = contents.H1
	b.res.Artifacts[len(b.res.Artifacts)-1].GoH1 = contents.H1
	return b.hashClaim(evidence.ArtifactZip, evidence.PredicateZipHash, evidence.ScopeDistribution, contents.H1, b.in.ZipDigest)
}

func (b *builder) candidates(names []string) (selected []license.Candidate, total int) {
	for _, name := range names {
		if c, ok := license.Classify(name); ok {
			selected = append(selected, c)
		}
	}
	license.SortCandidates(selected)
	total = len(selected)
	if total > b.cfg.MaxCandidates {
		selected = selected[:b.cfg.MaxCandidates]
	}
	return selected, total
}

func (b *builder) plan(names []string) map[string]archive.Want {
	wants := make(map[string]archive.Want)
	if b.cfg.SourceHeaders {
		for _, name := range names {
			if license.IsHeaderSource(name) {
				wants[name] = archive.Want{Bytes: b.cfg.HeaderBytes, Marker: []byte(license.HeaderMarker)}
			}
		}
	}
	selected, _ := b.candidates(names)
	for _, c := range selected {
		wants[c.Path] = archive.Want{Bytes: b.cfg.MaxFileBytes}
	}
	wants["go.mod"] = archive.Want{Bytes: 16 << 20}
	return wants
}

func (b *builder) manifest(context.Context, archive.Limits) error {
	if b.archive == nil || b.in.Mod == nil {
		return nil
	}
	inside := b.archive.Captured["go.mod"]
	switch {
	case inside != nil && inside.SHA256 == jsonx.Digest(b.in.Mod):
		b.res.Manifest = evidence.StatusMatch
	case inside != nil:
		b.res.Manifest = evidence.StatusMismatch
		b.res.ManifestNote = "go.mod inside the zip differs from the separately served go.mod"
	case bytes.Equal(b.in.Mod, []byte("module "+modfile.AutoQuote(b.ref.Path)+"\n")):
		b.res.Manifest = evidence.StatusSynthesized
		b.res.ManifestNote = "the zip has no go.mod; the served go.mod is the form Go synthesizes for legacy modules"
		c, err := evidence.NewClaim(b.module, evidence.PredicateManifestSynthetic, evidence.Scope{Kind: evidence.ScopeManifest}, evidence.ClaimValue{Status: "synthesized"},
			evidence.ClaimSource{Kind: evidence.SourceModuleProxy, ID: "go.mod comparison"}, jsonx.Digest(b.in.Mod), b.in.ZipDigest)
		return b.add(evidence.ArtifactMod, c, err)
	default:
		b.res.Manifest = evidence.StatusMismatch
		b.res.ManifestNote = "the zip has no go.mod but the served go.mod is not the synthesized form"
	}
	return nil
}

func (b *builder) licenses(context.Context, archive.Limits) error {
	if b.archive == nil {
		return nil
	}
	selected, total := b.candidates(b.archive.Names)
	truncated := total > len(selected)
	for _, c := range selected {
		if err := b.candidate(c, b.archive.Captured[c.Path]); err != nil {
			return err
		}
	}
	if truncated {
		b.res.Incomplete = append(b.res.Incomplete, "license_candidate_limit_exceeded")
		b.res.Limitations = append(b.res.Limitations, "license_candidates_truncated")
		b.diagnose("license_candidates_truncated", evidence.SeverityWarning, "%d candidate files found, only %d examined", total, len(selected))
	}
	status := "candidates_found"
	if total == 0 {
		status = "none_found"
	}
	c, err := evidence.NewClaim(b.module, evidence.PredicateLicenseSearch, evidence.Scope{Kind: evidence.ScopeDistribution},
		evidence.ClaimValue{Status: status, Count: &total, Truncated: truncated},
		evidence.ClaimSource{Kind: evidence.SourceDetector, ID: "candidate-rules", Version: b.cfg.CandidateRulesVersion, ConfigDigest: b.cfgID}, b.in.ZipDigest)
	return b.add(evidence.ArtifactZip, c, err)
}

func (b *builder) candidate(c license.Candidate, file *archive.Captured) error {
	b.res.Artifacts = append(b.res.Artifacts, evidence.Artifact{
		ID: file.SHA256, Kind: evidence.ArtifactFile, SizeBytes: file.Size, Disposition: evidence.DispositionStored, Path: c.Path,
	})
	scope := evidence.Scope{Kind: evidence.ScopeArchiveFile, Path: c.Path}
	value := evidence.ClaimValue{Role: string(c.Role), MatchedRule: c.Rule, SizeBytes: &file.Size}
	if c.Path == "LICENSE" {
		value.RepositoryRootInheritance = "unknown"
	}
	present, err := evidence.NewClaim(b.module, evidence.PredicateFilePresent, scope, value,
		evidence.ClaimSource{Kind: evidence.SourceArchive, ID: "candidate-rules", Version: b.cfg.CandidateRulesVersion}, file.SHA256)
	if err := b.add(evidence.ArtifactZip, present, err); err != nil {
		return err
	}
	if file.Capped {
		b.res.Incomplete = append(b.res.Incomplete, "license_file_oversized")
		b.res.Limitations = append(b.res.Limitations, "license_file_oversized")
		b.diagnose("license_file_oversized", evidence.SeverityWarning, "%s is %d bytes, above the %d byte detection limit; it was hashed but not classified", c.Path, file.Size, b.cfg.MaxFileBytes)
		return nil
	}
	b.res.Files[file.SHA256] = file.Data
	if err := b.declarations(scope, file); err != nil {
		return err
	}
	if c.Role == license.RoleNotice || c.Role == license.RoleAttribution {
		return nil
	}
	return b.detection(scope, file)
}

func (b *builder) detection(scope evidence.Scope, file *archive.Captured) error {
	d := license.Detect(file.Data, b.cfg)
	value := evidence.ClaimValue{
		Determination: string(d.Determination), SPDXCandidates: d.SPDX, OtherIDs: d.OtherIDs, CoverageBP: &d.CoverageBP,
	}
	for _, m := range d.Matches {
		value.Matches = append(value.Matches, evidence.TextMatch{ID: m.ID, Start: m.Start, End: m.End, URL: m.URL})
	}
	c, err := evidence.NewClaim(b.module, evidence.PredicateLicenseDetected, scope, value,
		evidence.ClaimSource{Kind: evidence.SourceDetector, ID: b.cfg.Detector, Version: b.cfg.DetectorVersion, ConfigDigest: b.cfgID}, file.SHA256)
	return b.add(evidence.ArtifactZip, c, err)
}

func (b *builder) declarationSource() evidence.ClaimSource {
	return evidence.ClaimSource{Kind: evidence.SourceDeclaration, ID: license.HeaderScannerID, Version: b.cfg.HeaderScanVersion, ConfigDigest: b.cfgID}
}

func headerValue(h license.Header) evidence.ClaimValue {
	valid := h.Valid
	return evidence.ClaimValue{RawText: h.Raw, Expression: h.Expression, SPDXCandidates: h.Licenses, OtherIDs: h.Unknown, Valid: &valid}
}

func (b *builder) declarations(scope evidence.Scope, file *archive.Captured) error {
	headers, truncated := license.ScanHeaders(file.Data)
	if room := license.MaxModuleHeaders - b.headed; len(headers) > room {
		headers, truncated = headers[:room], true
	}
	if truncated {
		b.tooManyDeclarations()
	}
	b.headed += len(headers)
	for _, h := range headers {
		c, err := evidence.NewClaim(b.module, evidence.PredicateLicenseDeclared, scope, headerValue(h), b.declarationSource(), file.SHA256)
		if err := b.add(evidence.ArtifactZip, c, err); err != nil {
			return err
		}
	}
	return nil
}

func (b *builder) tooManyDeclarations() {
	const code = "license_declarations_truncated"
	if slices.Contains(b.res.Limitations, code) {
		return
	}
	b.res.Incomplete = append(b.res.Incomplete, "license_declaration_limit_exceeded")
	b.res.Limitations = append(b.res.Limitations, code)
	b.diagnose(code, evidence.SeverityWarning, "more than %d different licence tags in one file or %d in the module; the rest was not recorded", license.MaxFileHeaders, license.MaxModuleHeaders)
}

func (b *builder) headers(context.Context, archive.Limits) error {
	if b.archive == nil || !b.cfg.SourceHeaders {
		return nil
	}
	type group struct {
		header license.Header
		files  []evidence.FileRef
	}
	groups := make(map[string]*group)
	for _, name := range slices.Sorted(maps.Keys(b.archive.Captured)) {
		if !license.IsHeaderSource(name) {
			continue
		}
		file := b.archive.Captured[name]
		text := file.Data
		if file.Capped {
			text = license.WholeLines(text)
		}
		found, truncated := license.ScanHeaders(text)
		if truncated {
			b.tooManyDeclarations()
		}
		for _, h := range found {
			g := groups[h.Key()]
			if g == nil {
				if b.headed == license.MaxModuleHeaders {
					b.tooManyDeclarations()
					continue
				}
				b.headed++
				g = &group{header: h}
				groups[h.Key()] = g
			}
			g.files = append(g.files, evidence.FileRef{Path: name, Digest: file.SHA256})
		}
	}
	for _, g := range groups {
		slices.SortFunc(g.files, func(x, y evidence.FileRef) int { return strings.Compare(x.Path, y.Path) })
		total := len(g.files)
		value := headerValue(g.header)
		value.Count = &total
		if total > b.cfg.MaxHeaderFiles {
			g.files = g.files[:b.cfg.MaxHeaderFiles]
			value.Truncated = true
			b.res.Limitations = append(b.res.Limitations, "source_header_file_list_truncated")
		}
		value.Files = g.files
		c, err := evidence.NewClaim(b.module, evidence.PredicateLicenseDeclared, evidence.Scope{Kind: evidence.ScopeArchiveFileSet}, value, b.declarationSource(), b.in.ZipDigest)
		if err := b.add(evidence.ArtifactZip, c, err); err != nil {
			return err
		}
	}
	return nil
}

func (b *builder) external(context.Context, archive.Limits) error {
	if b.in.DepsDev != nil {
		id := b.artifact(evidence.ArtifactDepsDev, b.in.DepsDev, "")
		list, err := depsdev.Claims(b.module, b.in.DepsDev, id)
		if err != nil {
			b.res.Incomplete = append(b.res.Incomplete, "deps_dev_malformed")
			b.diagnose("deps_dev_malformed", evidence.SeverityWarning, "%v", err)
		}
		for _, c := range list {
			if err := b.add(evidence.ArtifactDepsDev, c, nil); err != nil {
				return err
			}
		}
	}
	for _, doc := range b.in.Assertions {
		id := b.artifact(evidence.ArtifactAssertions, doc, "")
		list, err := claims.AssertionClaims(b.module, doc, id)
		if err != nil {
			return err
		}
		for _, c := range list {
			if err := b.add(evidence.ArtifactAssertions, c, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *builder) lifecycle(context.Context, archive.Limits) error {
	if b.in.VersionList == nil {
		return nil
	}
	b.artifact(evidence.ArtifactVersionList, b.in.VersionList, "")
	if b.in.LatestMod == nil {
		return nil
	}
	h1, err := archive.ModHash(b.in.LatestMod)
	if err != nil {
		return err
	}
	id := b.artifact(evidence.ArtifactLatestMod, b.in.LatestMod, h1)
	controlling, err := lifecycle.ControllingVersion(b.ref.Path, b.in.VersionList)
	if err == nil {
		var list []evidence.Claim
		list, err = lifecycle.Claims(b.module, controlling, b.in.LatestMod, id)
		for _, c := range list {
			if err := b.add(evidence.ArtifactLatestMod, c, nil); err != nil {
				return err
			}
		}
	}
	if err != nil {
		b.res.Incomplete = append(b.res.Incomplete, "lifecycle_unreadable")
		b.diagnose("lifecycle_unreadable", evidence.SeverityWarning, "%v", err)
		return nil
	}
	b.res.Limitations = append(b.res.Limitations, "lifecycle_observation_is_time_bound")
	return nil
}
