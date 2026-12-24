package inspector

import (
	"io"
	"time"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/diff"
	"github.com/naman9271/Module-Evidence/internal/export"
	"github.com/naman9271/Module-Evidence/internal/inventory"
	"github.com/naman9271/Module-Evidence/internal/policy"
)

var (
	ErrInvalidInventory = inventory.ErrInvalid
	ErrUnsupportedBOM   = export.ErrUnsupportedBOM
	ErrSignedBOM        = export.ErrSignedBOM
)

type InventoryOptions struct {
	Scope     string
	GoVersion string
	Baseline  *Baseline
	Now       time.Time
}

func ReadInventory(r io.Reader, opts InventoryOptions) (*evidence.Inventory, error) {
	in := inventory.Options{Scope: opts.Scope, GoVersion: opts.GoVersion, Now: opts.Now}
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	if opts.Baseline != nil {
		in.Baseline = opts.Baseline.inner
	}
	return inventory.Read(r, in)
}

type EvidenceSet struct {
	Digest      string
	Results     []*Result
	Attempts    []evidence.Attempt
	ReplayLevel evidence.ReplayLevel
}

func (s EvidenceSet) Reports() []*evidence.Report {
	out := make([]*evidence.Report, 0, len(s.Results))
	for _, r := range s.Results {
		out = append(out, r.Report)
	}
	return out
}

func Diff(before, after EvidenceSet) *evidence.Diff {
	return diff.Compare(
		diff.Side{Digest: before.Digest, Reports: before.Reports(), Attempts: before.Attempts},
		diff.Side{Digest: after.Digest, Reports: after.Reports(), Attempts: after.Attempts},
	)
}

type PolicyOptions struct {
	Now      time.Time
	Baseline *EvidenceSet
}

func EvaluatePolicy(set EvidenceSet, cfg config.Config, opts PolicyOptions) (*evidence.PolicyResult, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	in := policy.Options{Now: opts.Now, EvidenceDigest: set.Digest, Level: set.ReplayLevel}
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	if opts.Baseline != nil {
		in.Baseline, in.BaselineDigest = opts.Baseline.Reports(), opts.Baseline.Digest
	}
	return policy.Evaluate(set.Reports(), set.Attempts, cfg, in)
}

type EnrichOptions struct {
	SidecarName string
	SidecarOnly bool
}

type Enrichment struct {
	Sidecar     *evidence.Sidecar
	SidecarData []byte
	BOM         []byte
}

func Enrich(bom []byte, set EvidenceSet, opts EnrichOptions) (*Enrichment, error) {
	doc, err := export.ReadBOM(bom)
	if err != nil {
		return nil, err
	}
	reports := make([]export.Report, 0, len(set.Results))
	for _, r := range set.Results {
		reports = append(reports, export.Report{Digest: r.Digest, Report: r.Report})
	}
	out := &Enrichment{Sidecar: doc.Sidecar(reports)}
	if out.SidecarData, err = evidence.Encode(out.Sidecar); err != nil {
		return nil, err
	}
	if opts.SidecarOnly {
		return out, nil
	}
	var ref *export.SidecarRef
	if opts.SidecarName != "" {
		ref = &export.SidecarRef{Name: opts.SidecarName, Digest: digestOf(out.SidecarData)}
	}
	out.BOM, err = doc.Enrich(reports, ref)
	return out, err
}
