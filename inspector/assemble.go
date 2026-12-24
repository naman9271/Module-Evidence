package inspector

import (
	"slices"
	"strings"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/analyze"
	"github.com/naman9271/Module-Evidence/internal/claims"
	"github.com/naman9271/Module-Evidence/internal/integrity/sumdb"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
)

func (s *session) proofArtifact(proof []sumdb.Proof) evidence.Artifact {
	data := sumdb.EncodeProof(proof)
	a := evidence.Artifact{
		ID: jsonx.Digest(data), Kind: evidence.ArtifactSumDBProof, SizeBytes: int64(len(data)), Disposition: evidence.DispositionStored,
	}
	if _, err := s.store.Path(a.ID); err != nil {
		a.Disposition = evidence.DispositionDigestOnly
	}
	return a
}

func (s *session) assemble(req Request, a *analyze.Result, checks []evidence.Verification, rejected bool) (*Result, error) {
	m, err := analyze.Module(s.ref)
	if err != nil {
		return nil, err
	}
	comparisons, err := claims.Compare(a.Claims, s.unavailable)
	if err != nil {
		return nil, err
	}
	semantic, err := evidence.SemanticDigest(a.Claims)
	if err != nil {
		return nil, err
	}
	s.run.FinishedAt = s.opts.Now().UTC()
	s.run.IncompleteCause = unique(s.incomplete)
	switch {
	case rejected:
		s.run.Completion = evidence.Rejected
	case len(s.run.IncompleteCause) > 0:
		s.run.Completion = evidence.Incomplete
	default:
		s.run.Completion = evidence.Complete
	}
	r := &evidence.Report{
		SchemaVersion:     evidence.SchemaVersion,
		Kind:              evidence.KindModuleReport,
		Module:            m,
		Selection:         req.Selection,
		Run:               s.run,
		Artifacts:         nonNil(a.Artifacts),
		Verifications:     nonNil(checks),
		Claims:            nonNil(a.Claims),
		Comparisons:       nonNil(comparisons),
		LicenseConclusion: evidence.NoAssertion,
		Limitations:       nonNil(unique(s.limitations)),
		Diagnostics:       nonNil(s.diagnostics),
		SemanticDigest:    semantic,
	}
	r.Acquisitions = nonNil(s.knownAcquisitions(a.Artifacts))
	r.Observations = nonNil(s.observations(a))
	r.Assurance = analyze.Assess(r, a.ZipStatus)
	if err := r.Validate(); err != nil {
		return nil, err
	}
	data, err := evidence.Encode(r)
	if err != nil {
		return nil, err
	}
	digest, err := s.store.PutManifest(data)
	if err != nil {
		return nil, err
	}
	return &Result{Report: r, Digest: digest, Data: data}, nil
}

func nonNil[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}

func unique(list []string) []string {
	out := slices.Clone(list)
	slices.Sort(out)
	return slices.Compact(out)
}

func (s *session) knownAcquisitions(artifacts []evidence.Artifact) []evidence.Acquisition {
	known := make(map[string]bool, len(artifacts))
	for _, a := range artifacts {
		known[a.ID] = true
	}
	out := slices.Clone(s.acquisitions)
	for i := range out {
		if out[i].ArtifactID != "" && !known[out[i].ArtifactID] {
			out[i].ArtifactID = ""
			out[i].Reason = strings.TrimSpace(out[i].Reason + " response held no usable data and was not kept")
		}
	}
	return out
}

func (s *session) observations(a *analyze.Result) []evidence.Observation {
	out := make([]evidence.Observation, 0, len(a.Claims))
	for _, c := range a.Claims {
		o := evidence.Observation{ClaimID: c.ID, RunID: s.run.ID, ObservedAt: s.run.StartedAt}
		if b := s.blobs[a.ClaimSource[c.ID]]; b != nil {
			o.AcquisitionID = b.record.ID
			if external(c.Source.Kind) {
				o.ObservedAt = b.record.ObservedAt
			}
		}
		out = append(out, o)
	}
	return out
}

func external(kind evidence.SourceKind) bool {
	return kind == evidence.SourceDepsDev || kind == evidence.SourceModuleProxy
}
