package bundle

import (
	"context"
	"fmt"
	"slices"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/acquire/depsdev"
	"github.com/naman9271/Module-Evidence/internal/analyze"
	"github.com/naman9271/Module-Evidence/internal/archive"
	"github.com/naman9271/Module-Evidence/internal/claims"
	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/integrity/sumdb"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/license"
	"github.com/naman9271/Module-Evidence/internal/version"
)

type VerifyOptions struct {
	ManifestPin string
	Replay      bool
	TrustRoot   sumdb.TrustRoot
	Ceiling     archive.Limits
}

func Verify(ctx context.Context, b *Bundle, opts VerifyOptions) (*evidence.BundleVerification, error) {
	v := &evidence.BundleVerification{
		SchemaVersion:  evidence.SchemaVersion,
		Kind:           evidence.KindVerification,
		ToolVersion:    version.Tool,
		ManifestDigest: b.ManifestDigest,
		ManifestPin:    "not_pinned",
		Profile:        b.Manifest.Profile,
		OfferedLevel:   b.Manifest.ReplayLevel,
		BlobsVerified:  b.BlobCount(),
		Reports:        []evidence.ReportVerification{},
		Problems:       append([]string{}, b.Problems...),
		Limitations:    slices.Clone(b.Manifest.Limitations),
	}
	if opts.ManifestPin != "" {
		if !evidence.ValidDigest(opts.ManifestPin) {
			return nil, fmt.Errorf("%w: manifest pin must be a sha256 digest", ErrInvalid)
		}
		if opts.ManifestPin != b.ManifestDigest {
			return nil, fmt.Errorf("%w: manifest digest is %s, expected %s", ErrTamper, b.ManifestDigest, opts.ManifestPin)
		}
		v.ManifestPin = "match"
		v.Limitations = slices.DeleteFunc(v.Limitations, func(s string) bool { return s == "manifest_is_not_signed" })
	}
	for _, in := range b.Reports {
		rv, err := verifyReport(ctx, b, in, opts)
		if err != nil {
			return nil, err
		}
		v.Reports = append(v.Reports, rv)
	}
	v.Passed = len(v.Problems) == 0
	for _, r := range v.Reports {
		if len(r.Problems) > 0 || r.Replay == evidence.ReplayMismatch || r.LogProof == evidence.ProofFailed {
			v.Passed = false
		}
	}
	v.AchievedLevel = achieved(v, opts.Replay)
	if v.AchievedLevel == evidence.L3 {
		v.Limitations = append(v.Limitations, "checksum_log_proof_check_is_experimental")
		slices.Sort(v.Limitations)
	}
	return v, nil
}

func achieved(v *evidence.BundleVerification, replay bool) evidence.ReplayLevel {
	if !v.Passed {
		return evidence.LevelNone
	}
	all := func(check func(evidence.ReportVerification) bool) bool {
		return len(v.Reports) > 0 && !slices.ContainsFunc(v.Reports, func(r evidence.ReportVerification) bool { return !check(r) })
	}
	reproduced := replay && all(func(r evidence.ReportVerification) bool { return r.Replay == evidence.ReplayReproduced })
	proven := all(func(r evidence.ReportVerification) bool { return r.LogProof == evidence.ProofVerified })
	switch {
	case reproduced && proven:
		return evidence.L3
	case reproduced:
		return evidence.L2
	case v.BlobsVerified > 0:
		return evidence.L1
	}
	return evidence.L0
}

func verifyReport(ctx context.Context, b *Bundle, in Input, opts VerifyOptions) (evidence.ReportVerification, error) {
	r := in.Report
	rv := evidence.ReportVerification{
		Module: r.Module.String(), ReportDigest: jsonx.Digest(in.Data), Completion: r.Run.Completion,
		Replay: evidence.ReplayNotRun, LogProof: evidence.ProofNotIncluded, ClaimsRecorded: len(r.Claims), Problems: []string{},
	}
	for _, a := range r.Artifacts {
		if a.Kind == evidence.ArtifactSumDBProof {
			rv.LogProof = evidence.ProofNotChecked
		}
	}
	if !opts.Replay {
		return rv, nil
	}
	cfg := detectorConfig(r.Run.Detector)
	if !cfg.Supported() {
		rv.Replay = evidence.ReplayUnsupported
		return rv, nil
	}
	if id, err := cfg.Digest(); err != nil || id != r.Run.Detector.ConfigDigest {
		rv.Problems = append(rv.Problems, "the recorded detector configuration does not match its digest")
		rv.Replay = evidence.ReplayMismatch
		return rv, nil
	}
	if err := cfg.CheckLimits(); err != nil {
		rv.Problems = append(rv.Problems, "the recorded detector limits are outside the allowed range: "+err.Error())
		rv.Replay = evidence.ReplayMismatch
		return rv, nil
	}
	inputs, ok, err := gather(b, r)
	if err != nil {
		return rv, err
	}
	if !ok {
		rv.Replay = evidence.ReplayMissing
		return rv, nil
	}
	ref := identity.Ref{Path: r.Module.Path, Version: r.Module.Version}
	res, err := analyze.Run(ctx, ref, inputs, limits(r.Run.Limits, opts.Ceiling), cfg)
	if err != nil {
		if ctx.Err() != nil {
			return rv, ctx.Err()
		}
		rv.Replay = evidence.ReplayMismatch
		rv.Problems = append(rv.Problems, err.Error())
		return rv, nil
	}
	if res.ZipLimit && r.Assurance.ZipStructure == string(evidence.StatusValid) {
		rv.Replay = evidence.ReplayMissing
		return rv, nil
	}
	compareReplay(&rv, r, res)
	if err := verifyProof(b, r, ref, res, opts.TrustRoot, &rv); err != nil {
		return rv, err
	}
	return rv, nil
}

func detectorConfig(d evidence.Detector) license.Config {
	return license.Config{
		Detector: d.ID, DetectorVersion: d.Version, CandidateRulesVersion: d.CandidateRulesVersion,
		HeaderScanVersion: d.HeaderScanVersion, SPDXListVersion: d.SPDXListVersion, MinCoverageBP: d.MinCoverageBP,
		MaxFileBytes: d.MaxFileBytes, MaxCandidates: d.MaxCandidates, SourceHeaders: d.SourceHeaders,
		MaxHeaderFiles: d.MaxHeaderFiles, HeaderBytes: d.HeaderBytes,
	}
}

func limits(l evidence.Limits, ceiling archive.Limits) archive.Limits {
	return archive.Limits{
		MaxCompressed:   min(l.MaxZipBytes, ceiling.MaxCompressed),
		MaxUncompressed: min(l.MaxUncompressedBytes, ceiling.MaxUncompressed),
		MaxEntries:      min(l.MaxZipEntries, ceiling.MaxEntries),
	}
}

func gather(b *Bundle, r *evidence.Report) (analyze.Inputs, bool, error) {
	var in analyze.Inputs
	single := map[evidence.ArtifactKind]*[]byte{
		evidence.ArtifactMod: &in.Mod, evidence.ArtifactInfo: &in.Info, evidence.ArtifactDepsDev: &in.DepsDev,
		evidence.ArtifactVersionList: &in.VersionList, evidence.ArtifactLatestMod: &in.LatestMod,
	}
	for _, a := range r.Artifacts {
		if a.Kind == evidence.ArtifactFile || a.Kind == evidence.ArtifactSumDBProof {
			continue
		}
		path, err := b.Path(a.ID)
		if err != nil {
			return in, false, nil
		}
		if a.Kind == evidence.ArtifactZip {
			in.ZipPath, in.ZipDigest, in.ZipSize = path, a.ID, a.SizeBytes
			continue
		}
		data, err := b.Read(a.ID)
		if err != nil {
			return in, false, err
		}
		if target := single[a.Kind]; target != nil {
			*target = data
		}
		if a.Kind == evidence.ArtifactAssertions {
			in.Assertions = append(in.Assertions, data)
		}
	}
	return in, in.ZipPath != "" && in.Mod != nil, nil
}

func compareReplay(rv *evidence.ReportVerification, r *evidence.Report, res *analyze.Result) {
	recorded, replayed := evidence.ClaimIDs(r.Claims), evidence.ClaimIDs(res.Claims)
	for _, id := range recorded {
		if slices.Contains(replayed, id) {
			rv.ClaimsReproduced++
		} else {
			rv.Problems = append(rv.Problems, "claim was recorded but not reproduced: "+id)
		}
	}
	for _, id := range replayed {
		if !slices.Contains(recorded, id) {
			rv.Problems = append(rv.Problems, "claim was reproduced but not recorded: "+id)
		}
	}
	recomputed := map[evidence.Check]string{
		evidence.CheckGoSumZip: res.ZipH1, evidence.CheckSumDBZip: res.ZipH1,
		evidence.CheckGoSumMod: res.ModH1, evidence.CheckSumDBMod: res.ModH1,
	}
	local := map[evidence.Check]evidence.Status{
		evidence.CheckZipStructure: res.ZipStatus, evidence.CheckInfoVersion: res.InfoStatus,
		evidence.CheckManifestInZip: res.Manifest, evidence.CheckManifestModule: res.ModPath,
	}
	latest := make(map[string]bool)
	for _, a := range r.Artifacts {
		if a.Kind == evidence.ArtifactLatestMod {
			latest[a.ID] = true
		}
	}
	seen := make(map[evidence.Check]bool)
	for _, v := range r.Verifications {
		controlling := v.Check == evidence.CheckSumDBMod && seen[v.Check] && latest[v.ArtifactID]
		seen[v.Check] = true
		if want, ok := recomputed[v.Check]; ok && !controlling && v.Actual != "" && v.Actual != want {
			rv.Problems = append(rv.Problems, fmt.Sprintf("%s recorded hash %s, recomputed %s", v.Check, v.Actual, want))
		}
		if want, ok := local[v.Check]; ok && v.Status != want {
			rv.Problems = append(rv.Problems, fmt.Sprintf("%s recorded as %s, recomputed as %s", v.Check, v.Status, want))
		}
	}
	compareArtifacts(rv, r, res)
	compareCompleteness(rv, r, res)
	compareComparisons(rv, r, res)
	rv.Replay = evidence.ReplayReproduced
	if len(rv.Problems) > 0 {
		rv.Replay = evidence.ReplayMismatch
	}
}

func compareArtifacts(rv *evidence.ReportVerification, r *evidence.Report, res *analyze.Result) {
	type key struct {
		kind     evidence.ArtifactKind
		id, path string
	}
	recomputed := make(map[key]evidence.Artifact)
	for _, a := range res.Artifacts {
		recomputed[key{a.Kind, a.ID, a.Path}] = a
	}
	for _, a := range r.Artifacts {
		if a.Kind == evidence.ArtifactSumDBProof {
			continue
		}
		k := key{a.Kind, a.ID, a.Path}
		want, ok := recomputed[k]
		delete(recomputed, k)
		switch {
		case !ok:
			rv.Problems = append(rv.Problems, fmt.Sprintf("%s %s was recorded but is not part of the recomputed evidence", a.Kind, a.ID))
		case a.GoH1 != want.GoH1:
			rv.Problems = append(rv.Problems, fmt.Sprintf("%s %s recorded with hash %q, recomputed %q", a.Kind, a.ID, a.GoH1, want.GoH1))
		}
	}
	for _, a := range res.Artifacts {
		if _, missing := recomputed[key{a.Kind, a.ID, a.Path}]; missing {
			rv.Problems = append(rv.Problems, fmt.Sprintf("%s %s is part of the recomputed evidence but was not recorded", a.Kind, a.ID))
		}
	}
}

func compareCompleteness(rv *evidence.ReportVerification, r *evidence.Report, res *analyze.Result) {
	for _, cause := range res.Incomplete {
		if !slices.Contains(r.Run.IncompleteCause, cause) {
			rv.Problems = append(rv.Problems, "the report does not say that it is incomplete: "+cause)
		}
	}
	for _, limitation := range res.Limitations {
		if !slices.Contains(r.Limitations, limitation) {
			rv.Problems = append(rv.Problems, "the report leaves out a limitation: "+limitation)
		}
	}
	if want := analyze.Assess(r, res.ZipStatus); r.Assurance != want {
		rv.Problems = append(rv.Problems, "the recorded assurance summary does not follow from the evidence")
	}
}

func compareComparisons(rv *evidence.ReportVerification, r *evidence.Report, res *analyze.Result) {
	var unavailable []string
	if slices.Contains(r.Limitations, "deps_dev_unavailable") {
		unavailable = append(unavailable, depsdev.SourceID)
	}
	list, err := claims.Compare(res.Claims, unavailable)
	if err != nil {
		rv.Problems = append(rv.Problems, err.Error())
		return
	}
	same := slices.EqualFunc(list, r.Comparisons, func(a, b evidence.Comparison) bool { return a.ID == b.ID })
	if !same {
		rv.Problems = append(rv.Problems, "the recorded comparisons differ from the recomputed ones")
	}
}

func verifyProof(b *Bundle, r *evidence.Report, ref identity.Ref, res *analyze.Result, root sumdb.TrustRoot, rv *evidence.ReportVerification) error {
	for _, a := range r.Artifacts {
		if a.Kind != evidence.ArtifactSumDBProof {
			continue
		}
		if _, err := b.Path(a.ID); err != nil {
			return nil
		}
		data, err := b.Read(a.ID)
		if err != nil {
			return err
		}
		fail := func(reason string) {
			rv.LogProof = evidence.ProofFailed
			rv.Problems = append(rv.Problems, "checksum log proof: "+reason)
		}
		proof, err := sumdb.DecodeProof(data)
		if err != nil {
			fail(err.Error())
			return nil
		}
		rec, err := sumdb.VerifyProof(root, ref, proof)
		switch {
		case err != nil:
			fail(err.Error())
		case rec.Status != sumdb.Verified:
			fail(rec.Reason)
		case rec.Zip != res.ZipH1 || rec.Mod != res.ModH1:
			fail("the logged hashes differ from the recomputed hashes")
		default:
			rv.LogProof = evidence.ProofVerified
			if rec.Checkpoint != nil {
				rv.Checkpoint = &evidence.Checkpoint{Log: root.Name, TreeSize: rec.Checkpoint.TreeSize, RootHash: rec.Checkpoint.RootHash, KeyIDs: rec.VerifiedBy}
			}
		}
		return nil
	}
	return nil
}
