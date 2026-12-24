package evidence

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/naman9271/Module-Evidence/internal/jsonx"
)

const claimProjection = "claim-v1"

type projection struct {
	Projection  string      `json:"projection"`
	SchemaMajor int         `json:"schema_major"`
	Module      projModule  `json:"module"`
	Predicate   Predicate   `json:"predicate"`
	Scope       Scope       `json:"scope"`
	Value       ClaimValue  `json:"value"`
	Source      ClaimSource `json:"source"`
	Evidence    []string    `json:"evidence"`
}

type projModule struct {
	Ecosystem string `json:"ecosystem"`
	Path      string `json:"path"`
	Version   string `json:"version"`
}

func NewClaim(m Module, predicate Predicate, scope Scope, value ClaimValue, source ClaimSource, evidence ...string) (Claim, error) {
	c := Claim{
		Subject:   m.String(),
		Predicate: predicate,
		Scope:     scope,
		Value:     normalizeValue(value),
		Source:    source,
		Evidence:  sortedSet(evidence),
	}
	id, err := ClaimID(m, c)
	if err != nil {
		return Claim{}, err
	}
	c.ID = id
	return c, nil
}

func ClaimID(m Module, c Claim) (string, error) {
	id, err := jsonx.DigestOf(projection{
		Projection:  claimProjection,
		SchemaMajor: schemaMajor,
		Module:      projModule{Ecosystem: m.Ecosystem, Path: m.Path, Version: m.Version},
		Predicate:   c.Predicate,
		Scope:       c.Scope,
		Value:       normalizeValue(c.Value),
		Source:      c.Source,
		Evidence:    sortedSet(c.Evidence),
	})
	if err != nil {
		return "", fmt.Errorf("computing claim id for %s: %w", c.Predicate, err)
	}
	return id, nil
}

func normalizeValue(v ClaimValue) ClaimValue {
	v.SPDXCandidates = optionalSet(v.SPDXCandidates)
	v.OtherIDs = optionalSet(v.OtherIDs)
	if len(v.Files) > 0 {
		v.Files = slices.Clone(v.Files)
		slices.SortFunc(v.Files, func(a, b FileRef) int { return cmp.Compare(a.Path, b.Path) })
	}
	return v
}

func optionalSet(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	return sortedSet(in)
}

func sortedSet(in []string) []string {
	out := append([]string{}, in...)
	slices.Sort(out)
	return slices.Compact(out)
}

func SemanticDigest(claims []Claim) (string, error) {
	return jsonx.DigestOf(ClaimIDs(claims))
}

func ClaimIDs(claims []Claim) []string {
	ids := make([]string, 0, len(claims))
	for _, c := range claims {
		ids = append(ids, c.ID)
	}
	return sortedSet(ids)
}

func SortClaims(claims []Claim) []Claim {
	slices.SortFunc(claims, func(a, b Claim) int {
		return cmp.Or(
			cmp.Compare(a.Predicate, b.Predicate),
			cmp.Compare(a.Scope.Kind, b.Scope.Kind),
			cmp.Compare(a.Scope.Path, b.Scope.Path),
			cmp.Compare(a.ID, b.ID),
		)
	})
	return slices.CompactFunc(claims, func(a, b Claim) bool { return a.ID == b.ID })
}

func ComparisonID(c Comparison) (string, error) {
	return jsonx.DigestOf(struct {
		Projection string           `json:"projection"`
		Topic      string           `json:"topic"`
		Status     ComparisonStatus `json:"status"`
		ClaimIDs   []string         `json:"claim_ids"`
	}{"comparison-v1", c.Topic, c.Status, sortedSet(c.ClaimIDs)})
}
