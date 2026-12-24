package inspector

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/acquire/depsdev"
	"github.com/naman9271/Module-Evidence/internal/analyze"
	"github.com/naman9271/Module-Evidence/internal/archive"
	"github.com/naman9271/Module-Evidence/internal/claims"
	"github.com/naman9271/Module-Evidence/internal/fetch"
	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/integrity/gosum"
	"github.com/naman9271/Module-Evidence/internal/integrity/sumdb"
	"github.com/naman9271/Module-Evidence/internal/lifecycle"
	"github.com/naman9271/Module-Evidence/internal/setup"
	"github.com/naman9271/Module-Evidence/internal/store"
)

type Request struct {
	Path           string
	Version        string
	ZipFile        string
	ModFile        string
	InfoFile       string
	ZipPins        []string
	ModPins        []string
	BaselineDigest string
	Selection      *evidence.Selection
	Assertions     [][]byte
}

type Result struct {
	Report *evidence.Report
	Digest string
	Data   []byte
}

func (r *Result) IntegrityFailure() bool {
	return r.Report.Run.Completion == evidence.Rejected
}

func (i *Inspector) Inspect(ctx context.Context, req Request) (*Result, error) {
	ref, err := identity.New(req.Path, req.Version)
	if err != nil {
		return nil, err
	}
	for _, doc := range req.Assertions {
		if _, err := claims.DecodeAssertions(doc); err != nil {
			return nil, err
		}
	}
	s := &session{
		Inspector: i, ref: ref, private: i.policy.IsPrivate(ref.Path),
		run: i.newRun(req.BaselineDigest), blobs: make(map[evidence.ArtifactKind]*blob),
	}
	defer s.cleanup()
	return s.inspect(ctx, req)
}

func (s *session) inspect(ctx context.Context, req Request) (*Result, error) {
	in, err := s.collect(ctx, req)
	if err != nil {
		return nil, err
	}
	analysis, err := analyze.Run(ctx, s.ref, in, setup.ArchiveLimits(s.cfg), s.detector)
	if err != nil {
		return nil, err
	}
	s.incomplete = append(s.incomplete, analysis.Incomplete...)
	s.limitations = append(s.limitations, analysis.Limitations...)
	s.diagnostics = append(s.diagnostics, analysis.Diagnostics...)

	checks, proof, err := s.verify(ctx, req, analysis)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rejected := integrityFailure(checks)
	if rejected {
		s.reject(analysis)
	} else if err := s.persist(req.Assertions, analysis, proof); err != nil {
		return nil, err
	}
	if len(proof) > 0 && !rejected {
		analysis.Artifacts = append(analysis.Artifacts, s.proofArtifact(proof))
	}
	return s.assemble(req, analysis, checks, rejected)
}

func (s *session) collect(ctx context.Context, req Request) (analyze.Inputs, error) {
	var in analyze.Inputs
	escPath, escVersion, err := s.ref.Escaped()
	if err != nil {
		return in, err
	}
	base := strings.TrimRight(s.cfg.Network.ProxyURL, "/") + "/" + escPath + "/@v/"
	meta := s.cfg.Limits.MaxMetadataBytes

	localOnly := req.ZipFile != "" || req.ModFile != ""
	if req.InfoFile == "" && (s.opts.Offline || s.private) && localOnly {
		s.limitations = append(s.limitations, "version_metadata_not_collected")
	} else if in.Info, err = s.bytes(ctx, "info", want{
		kind: evidence.ArtifactInfo, source: evidence.SourceModuleProxy, local: req.InfoFile, url: base + escVersion + ".info", maxBytes: meta, timeout: s.metaTimeout, immutable: true,
	}); err != nil {
		return in, err
	}
	if in.Mod, err = s.bytes(ctx, "mod", want{
		kind: evidence.ArtifactMod, source: evidence.SourceModuleProxy, local: req.ModFile, url: base + escVersion + ".mod", maxBytes: meta, timeout: s.metaTimeout, immutable: true,
	}); err != nil {
		return in, err
	}
	zip, outcome, err := s.acquire(ctx, want{
		kind: evidence.ArtifactZip, source: evidence.SourceModuleProxy, local: req.ZipFile, url: base + escVersion + ".zip", maxBytes: s.cfg.Limits.MaxZipBytes, timeout: s.zipTimeout, immutable: true,
	})
	if err != nil {
		return in, err
	}
	if zip == nil {
		s.missing("zip", outcome)
	} else {
		in.ZipPath, in.ZipDigest, in.ZipSize = zip.path, zip.digest, zip.size
	}
	in.Assertions = req.Assertions
	if s.cfg.Sources.DepsDev {
		if err := s.collectDepsDev(ctx, &in); err != nil {
			return in, err
		}
	}
	if s.cfg.Sources.Lifecycle {
		if err := s.collectLifecycle(ctx, &in, base); err != nil {
			return in, err
		}
	}
	return in, nil
}

func (s *session) missing(name string, outcome fetch.Outcome) {
	s.incomplete = append(s.incomplete, name+"_"+string(outcome))
}

func (s *session) bytes(ctx context.Context, name string, w want) ([]byte, error) {
	b, outcome, err := s.acquire(ctx, w)
	if err != nil {
		return nil, err
	}
	if b == nil {
		if name != "" {
			s.missing(name, outcome)
		}
		return nil, nil
	}
	return b.read()
}

func (s *session) collectDepsDev(ctx context.Context, in *analyze.Inputs) error {
	b, outcome, err := s.acquire(ctx, want{
		kind: evidence.ArtifactDepsDev, source: evidence.SourceDepsDev, url: depsdev.VersionURL(s.cfg.Network.DepsDevURL, s.ref),
		maxBytes: s.cfg.Limits.MaxMetadataBytes, timeout: s.metaTimeout,
	})
	if err != nil {
		return err
	}
	switch {
	case b != nil:
		in.DepsDev, err = b.read()
		return err
	case outcome == fetch.NotFound:
		s.limitations = append(s.limitations, "deps_dev_has_no_record")
	default:
		s.missing("deps_dev", outcome)
		s.limitations = append(s.limitations, "deps_dev_unavailable")
		s.unavailable = append(s.unavailable, depsdev.SourceID)
	}
	return nil
}

func (s *session) collectLifecycle(ctx context.Context, in *analyze.Inputs, base string) error {
	list, err := s.bytes(ctx, "version_list", want{
		kind: evidence.ArtifactVersionList, source: evidence.SourceModuleProxy, url: base + "list", maxBytes: s.cfg.Limits.MaxMetadataBytes, timeout: s.metaTimeout,
	})
	if err != nil || list == nil {
		return err
	}
	controlling, err := lifecycle.ControllingVersion(s.ref.Path, list)
	if errors.Is(err, lifecycle.ErrNoVersions) {
		list, err = s.bytes(ctx, "latest_version", want{
			kind: evidence.ArtifactVersionList, source: evidence.SourceModuleProxy, url: strings.TrimSuffix(base, "@v/") + "@latest", maxBytes: s.cfg.Limits.MaxMetadataBytes, timeout: s.metaTimeout,
		})
		if err != nil || list == nil {
			return err
		}
		controlling, err = lifecycle.ControllingVersion(s.ref.Path, list)
	}
	in.VersionList = list
	if err != nil {
		s.missing("controlling_version", "unreadable")
		s.note("lifecycle_unreadable", evidence.SeverityWarning, "%v", err)
		return nil
	}
	_, esc, err := identity.Ref{Path: s.ref.Path, Version: controlling}.Escaped()
	if err != nil {
		return err
	}
	in.LatestMod, err = s.bytes(ctx, "controlling_mod", want{
		kind: evidence.ArtifactLatestMod, source: evidence.SourceModuleProxy, url: base + esc + ".mod", maxBytes: s.cfg.Limits.MaxMetadataBytes, timeout: s.metaTimeout, immutable: true,
	})
	return err
}

func (s *session) verify(ctx context.Context, req Request, a *analyze.Result) ([]evidence.Verification, []sumdb.Proof, error) {
	zipID, modID, infoID := s.digest(evidence.ArtifactZip), s.digest(evidence.ArtifactMod), s.digest(evidence.ArtifactInfo)
	checks := []evidence.Verification{
		{Check: evidence.CheckZipStructure, ArtifactID: zipID, Status: a.ZipStatus, Reason: a.ZipReason},
		{Check: evidence.CheckInfoVersion, ArtifactID: infoID, Status: a.InfoStatus, Reason: a.InfoReason},
		{Check: evidence.CheckManifestInZip, ArtifactID: modID, Status: a.Manifest, Reason: a.ManifestNote},
		{Check: evidence.CheckManifestModule, ArtifactID: modID, Status: a.ModPath, Reason: a.ModPathNote},
		pinCheck(evidence.CheckGoSumZip, zipID, req.ZipPins, a.ZipH1),
		pinCheck(evidence.CheckGoSumMod, modID, req.ModPins, a.ModH1),
	}
	rec, err := s.checksumRecord(ctx, s.ref)
	if err != nil {
		return nil, nil, err
	}
	checks = append(checks,
		s.logCheck(evidence.CheckSumDBZip, zipID, a.ZipH1, rec.Zip, rec),
		s.logCheck(evidence.CheckSumDBMod, modID, a.ModH1, rec.Mod, rec),
		agreement(req, rec),
	)
	if rec.Status == sumdb.Unavailable && !s.private && !s.opts.Offline {
		s.missing("sumdb", rec.Outcome)
	}
	if len(rec.SkippedKeys) > 0 && rec.Status == sumdb.Verified {
		s.limitations = append(s.limitations, "checksum_log_post_quantum_signature_not_verified")
	}
	if len(rec.Proof) == 0 {
		s.limitations = append(s.limitations, "checksum_log_proof_not_included")
	}
	if s.blobs[evidence.ArtifactLatestMod] != nil {
		if err := s.verifyControlling(ctx, a, &checks); err != nil {
			return nil, nil, err
		}
	}
	return checks, rec.Proof, nil
}

func (s *session) digest(kind evidence.ArtifactKind) string {
	if b := s.blobs[kind]; b != nil {
		return b.digest
	}
	return ""
}

func pinCheck(check evidence.Check, artifact string, pins []string, actual string) evidence.Verification {
	v := evidence.Verification{Check: check, ArtifactID: artifact, Status: evidence.StatusNoBaseline}
	if len(pins) == 0 {
		return v
	}
	if actual == "" {
		v.Status, v.Reason = evidence.StatusNotChecked, "a pin exists but the content hash could not be computed"
		return v
	}
	verdict, expected := gosum.Compare(pins, actual)
	switch verdict {
	case gosum.Match:
		v.Status = evidence.StatusMatch
	case gosum.Mismatch:
		v.Status = evidence.StatusMismatch
		if len(pins) > 1 {
			v.Reason = "the baseline holds more than one hash for this version"
		}
	case gosum.NoBaseline:
		v.Reason = "the baseline has no h1 hash for this version"
		return v
	}
	v.Expected, v.Actual = expected, actual
	return v
}

type logRecord struct {
	sumdb.Record
	skip   evidence.Status
	reason string
}

func (s *session) checksumRecord(ctx context.Context, ref identity.Ref) (logRecord, error) {
	switch {
	case s.policy.SkipsSumDB(ref.Path):
		return logRecord{skip: evidence.StatusExcludedByPolicy, reason: "module matches a private or no-sumdb pattern"}, nil
	case !s.cfg.Sources.SumDB:
		return logRecord{skip: evidence.StatusNotChecked, reason: "checksum database lookups are disabled in the configuration"}, nil
	case s.opts.Offline:
		return logRecord{skip: evidence.StatusNotChecked, reason: "offline mode; a cached log response is not treated as authenticated"}, nil
	}
	rec, err := s.lookup(ctx, ref, s.cfg.Sources.SumDBProof && ref == s.ref)
	if err != nil {
		return logRecord{}, err
	}
	s.record(evidence.Acquisition{
		Kind: evidence.ArtifactSumDBRecord, Source: evidence.SourceChecksumDB, Endpoint: s.sumdbRoot.URL, ObservedAt: rec.ObservedAt,
		Outcome: lookupOutcome(rec), Reason: rec.Reason,
	})
	return logRecord{Record: rec}, nil
}

func lookupOutcome(rec sumdb.Record) string {
	if rec.Outcome == "" {
		return string(rec.Status)
	}
	return string(rec.Outcome)
}

func (s *session) logCheck(check evidence.Check, artifact, actual, expected string, rec logRecord) evidence.Verification {
	v := evidence.Verification{Check: check, ArtifactID: artifact, TrustRootID: s.sumdbRoot.Name}
	switch {
	case rec.skip != "":
		v.Status, v.Reason = rec.skip, rec.reason
	case rec.Status == sumdb.Unavailable:
		v.Status, v.Reason = evidence.StatusUnavailable, rec.Reason
	case rec.Status == sumdb.AuthenticationFailed:
		v.Status, v.Reason = evidence.StatusAuthenticationFailed, rec.Reason
	case actual == "":
		v.Status, v.Reason, v.Expected = evidence.StatusNotChecked, "the content hash could not be computed", expected
	case actual == expected:
		v.Status = evidence.StatusMatch
	default:
		v.Status = evidence.StatusMismatch
	}
	if v.Status == evidence.StatusMatch || v.Status == evidence.StatusMismatch {
		v.Expected, v.Actual = expected, actual
		v.OfflineProofIncluded = len(rec.Proof) > 0
		if rec.Checkpoint != nil {
			v.Checkpoint = &evidence.Checkpoint{
				Log: s.sumdbRoot.Name, TreeSize: rec.Checkpoint.TreeSize, RootHash: rec.Checkpoint.RootHash, KeyIDs: rec.VerifiedBy,
			}
		}
	}
	return v
}

func agreement(req Request, rec logRecord) evidence.Verification {
	v := evidence.Verification{Check: evidence.CheckBaselineVsLog, Status: evidence.StatusNotChecked}
	if rec.skip != "" || rec.Status != sumdb.Verified || len(req.ZipPins)+len(req.ModPins) == 0 {
		return v
	}
	v.Status = evidence.StatusMatch
	for _, item := range []struct {
		name string
		pins []string
		log  string
	}{{"module zip", req.ZipPins, rec.Zip}, {"go.mod", req.ModPins, rec.Mod}} {
		if verdict, pin := gosum.Compare(item.pins, item.log); verdict == gosum.Mismatch {
			v.Status = evidence.StatusMismatch
			v.Expected, v.Actual = item.log, pin
			v.Reason = "the local baseline and the checksum log hold different hashes for the " + item.name
			return v
		}
	}
	return v
}

func (s *session) verifyControlling(ctx context.Context, a *analyze.Result, checks *[]evidence.Verification) error {
	list := s.blobs[evidence.ArtifactVersionList]
	if list == nil {
		return nil
	}
	data, err := list.read()
	if err != nil {
		return err
	}
	controlling, err := lifecycle.ControllingVersion(s.ref.Path, data)
	if err != nil {
		return nil
	}
	modBlob := s.blobs[evidence.ArtifactLatestMod]
	mod, err := modBlob.read()
	if err != nil {
		return err
	}
	h1, err := archive.ModHash(mod)
	if err != nil {
		return err
	}
	rec, err := s.checksumRecord(ctx, identity.Ref{Path: s.ref.Path, Version: controlling})
	if err != nil {
		return err
	}
	v := s.logCheck(evidence.CheckSumDBMod, modBlob.digest, h1, rec.Mod, rec)
	v.OfflineProofIncluded = false
	if v.Status == evidence.StatusMatch {
		return nil
	}
	v.Reason = strings.TrimSpace(fmt.Sprintf("go.mod of controlling version %s: %s", controlling, v.Reason))
	*checks = append(*checks, v)
	s.limitations = append(s.limitations, "controlling_manifest_not_authenticated")
	return nil
}

func integrityFailure(checks []evidence.Verification) bool {
	return slices.ContainsFunc(checks, evidence.Verification.FailsIntegrity)
}

func (s *session) reject(a *analyze.Result) {
	a.Claims = slices.DeleteFunc(a.Claims, func(c evidence.Claim) bool {
		return c.Predicate != evidence.PredicateZipHash && c.Predicate != evidence.PredicateModHash
	})
	for k := range a.Artifacts {
		a.Artifacts[k].Disposition = evidence.DispositionRejected
	}
	s.limitations = append(s.limitations, "claims_withheld_after_integrity_failure")
	s.unavailable = nil
	for _, b := range s.blobs {
		if b.key != "" && !b.staged {
			s.store.DropIndex(b.key)
		}
	}
}

func (s *session) persist(assertions [][]byte, a *analyze.Result, proof []sumdb.Proof) error {
	err := s.commit()
	for _, data := range slices.Concat(slices.Collect(maps.Values(a.Files)), assertions) {
		if err == nil {
			_, err = s.store.Put(data)
		}
	}
	if err == nil && len(proof) > 0 {
		_, err = s.store.Put(sumdb.EncodeProof(proof))
	}
	if errors.Is(err, store.ErrQuota) {
		s.incomplete = append(s.incomplete, "cache_quota_exceeded")
		s.note("cache_quota_exceeded", evidence.SeverityWarning, "%v", err)
		for k := range a.Artifacts {
			a.Artifacts[k].Disposition = evidence.DispositionDigestOnly
		}
		return nil
	}
	if err != nil {
		return err
	}
	for k, art := range a.Artifacts {
		if _, statErr := s.store.Path(art.ID); statErr != nil {
			a.Artifacts[k].Disposition = evidence.DispositionDigestOnly
		}
	}
	return nil
}
