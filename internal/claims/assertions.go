package claims

import (
	"fmt"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/spdx"
	"github.com/naman9271/Module-Evidence/schema"
)

type assertionDoc struct {
	SchemaVersion string `json:"schema_version"`
	Kind          string `json:"kind"`
	Source        struct {
		ID          string `json:"id"`
		Description string `json:"description,omitempty"`
	} `json:"source"`
	Assertions []struct {
		Path       string         `json:"path"`
		Version    string         `json:"version"`
		Licenses   []string       `json:"licenses,omitempty"`
		Expression string         `json:"expression,omitempty"`
		Scope      evidence.Scope `json:"scope"`
	} `json:"assertions"`
}

func DecodeAssertions(data []byte) (*assertionDoc, error) {
	if _, err := jsonx.Parse(data, jsonx.DefaultLimits); err != nil {
		return nil, fmt.Errorf("assertion document: %w", err)
	}
	if err := schema.Validate(schema.Assertions, data); err != nil {
		return nil, fmt.Errorf("assertion document: %w", err)
	}
	doc := new(assertionDoc)
	if err := jsonx.DecodeStrict(data, jsonx.DefaultLimits, doc); err != nil {
		return nil, fmt.Errorf("assertion document: %w", err)
	}
	if err := evidence.CheckSchemaVersion(doc.SchemaVersion); err != nil {
		return nil, err
	}
	for _, a := range doc.Assertions {
		if _, err := identity.New(a.Path, a.Version); err != nil {
			return nil, fmt.Errorf("assertion document: %w", err)
		}
	}
	return doc, nil
}

func AssertionClaims(m evidence.Module, data []byte, digest string) ([]evidence.Claim, error) {
	doc, err := DecodeAssertions(data)
	if err != nil {
		return nil, err
	}
	source := evidence.ClaimSource{Kind: evidence.SourceUserDocument, ID: doc.Source.ID}
	var out []evidence.Claim
	for _, a := range doc.Assertions {
		if a.Path != m.Path || a.Version != m.Version {
			continue
		}
		value := evidence.ClaimValue{Status: "reported"}
		if a.Expression != "" {
			value.RawText = a.Expression
			valid := false
			if expr, err := spdx.ParseExpression(a.Expression); err == nil {
				value.Expression = expr.Normalized
				value.SPDXCandidates = expr.Licenses
				value.OtherIDs = expr.Unknown
				valid = true
			}
			value.Valid = &valid
		}
		for _, l := range a.Licenses {
			if id, _, ok := spdx.Lookup(l); ok {
				value.SPDXCandidates = append(value.SPDXCandidates, id)
			} else {
				value.OtherIDs = append(value.OtherIDs, l)
			}
		}
		c, err := evidence.NewClaim(m, evidence.PredicateLicenseAsserted, a.Scope, value, source, digest)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}
