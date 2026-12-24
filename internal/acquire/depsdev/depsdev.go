package depsdev

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/egress"
	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/spdx"
)

const (
	DefaultURL = "https://api.deps.dev"
	SourceID   = "api.deps.dev/v3"
)

var ErrMalformed = errors.New("malformed deps.dev response")

func VersionURL(base string, ref identity.Ref) string {
	return strings.TrimRight(base, "/") + "/v3/systems/go/packages/" + escape(ref.Path) + "/versions/" + escape(ref.Version)
}

func escape(s string) string {
	return strings.ReplaceAll(url.PathEscape(s), "+", "%2B")
}

type response struct {
	VersionKey struct {
		System  string `json:"system"`
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"versionKey"`
	Licenses []string `json:"licenses"`
	Links    []struct {
		Label string `json:"label"`
		URL   string `json:"url"`
	} `json:"links"`
}

func Claims(m evidence.Module, data []byte, digest string) ([]evidence.Claim, error) {
	if _, err := jsonx.Parse(data, jsonx.Limits{MaxBytes: 4 << 20, MaxDepth: 32}); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	var r response
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if r.VersionKey.System != "GO" || r.VersionKey.Name != m.Path || r.VersionKey.Version != m.Version {
		return nil, fmt.Errorf("%w: response describes %s %s@%s, not %s", ErrMalformed, r.VersionKey.System, r.VersionKey.Name, r.VersionKey.Version, m)
	}
	source := evidence.ClaimSource{Kind: evidence.SourceDepsDev, ID: SourceID}
	licenses, err := evidence.NewClaim(m, evidence.PredicateLicenseAsserted, evidence.Scope{Kind: evidence.ScopeModuleVersion}, licenseValue(r.Licenses), source, digest)
	if err != nil {
		return nil, err
	}
	out := []evidence.Claim{licenses}
	for _, l := range r.Links {
		if l.Label != "SOURCE_REPO" {
			continue
		}
		u, err := url.Parse(l.URL)
		if err != nil || u.Host == "" {
			continue
		}
		repository := egress.Redact(u)
		origin, err := evidence.NewClaim(m, evidence.PredicateOrigin, evidence.Scope{Kind: evidence.ScopeModuleVersion}, evidence.ClaimValue{Repository: repository}, source, digest)
		if err != nil {
			return nil, err
		}
		out = append(out, origin)
	}
	return out, nil
}

func licenseValue(raw []string) evidence.ClaimValue {
	if len(raw) == 0 {
		return evidence.ClaimValue{Status: "none_reported"}
	}
	v := evidence.ClaimValue{Status: "reported"}
	for _, l := range raw {
		if id, _, ok := spdx.Lookup(l); ok {
			v.SPDXCandidates = append(v.SPDXCandidates, id)
		} else if l != "" {
			v.OtherIDs = append(v.OtherIDs, l)
		}
	}
	sorted := slices.Clone(raw)
	slices.Sort(sorted)
	v.RawText = strings.Join(sorted, ", ")
	if v.RawText == "" {
		v.RawText = "(empty)"
	}
	return v
}
