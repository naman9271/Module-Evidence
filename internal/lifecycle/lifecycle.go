package lifecycle

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/identity"
)

var ErrNoVersions = errors.New("proxy lists no usable versions")

const sourceID = "go.mod directives of the controlling version"

func ControllingVersion(path string, data []byte) (string, error) {
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		return latestInfoVersion(path, data)
	}
	var releases, prereleases, oldReleases, oldPrereleases []string
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		v := fields[0]
		if module.CanonicalVersion(v) != v || module.Check(path, v) != nil || module.IsPseudoVersion(v) {
			continue
		}
		old := strings.HasSuffix(v, "+incompatible")
		pre := semver.Prerelease(v) != ""
		switch {
		case !old && !pre:
			releases = append(releases, v)
		case !old:
			prereleases = append(prereleases, v)
		case !pre:
			oldReleases = append(oldReleases, v)
		default:
			oldPrereleases = append(oldPrereleases, v)
		}
	}
	for _, group := range [][]string{releases, prereleases, oldReleases, oldPrereleases} {
		if len(group) > 0 {
			semver.Sort(group)
			return group[len(group)-1], nil
		}
	}
	return "", ErrNoVersions
}

func latestInfoVersion(path string, data []byte) (string, error) {
	var info struct{ Version string }
	if err := json.Unmarshal(data, &info); err != nil {
		return "", fmt.Errorf("latest version response: %w", err)
	}
	if module.CanonicalVersion(info.Version) != info.Version || module.Check(path, info.Version) != nil {
		return "", fmt.Errorf("latest version response names invalid version %q", info.Version)
	}
	return info.Version, nil
}

func Claims(m evidence.Module, controlling string, mod []byte, modDigest string) ([]evidence.Claim, error) {
	f, err := modfile.ParseLax("go.mod", mod, nil)
	if err != nil {
		return nil, fmt.Errorf("go.mod of controlling version %s: %w", controlling, err)
	}
	ref := identity.Ref{Path: m.Path, Version: m.Version}
	scope := evidence.Scope{Kind: evidence.ScopeModuleLine, ControllingVersion: controlling}
	source := evidence.ClaimSource{Kind: evidence.SourceModuleProxy, ID: sourceID}

	retraction := evidence.ClaimValue{Status: "none_observed"}
	for _, r := range f.Retract {
		if semver.Compare(r.Low, ref.Version) <= 0 && semver.Compare(ref.Version, r.High) <= 0 {
			retraction = evidence.ClaimValue{Status: "retracted", Rationale: clip(r.Rationale)}
			break
		}
	}
	deprecation := evidence.ClaimValue{Status: "none_observed"}
	if f.Module != nil && f.Module.Deprecated != "" {
		deprecation = evidence.ClaimValue{Status: "deprecated", Rationale: clip(f.Module.Deprecated)}
	}
	var out []evidence.Claim
	for _, item := range []struct {
		predicate evidence.Predicate
		value     evidence.ClaimValue
	}{{evidence.PredicateRetraction, retraction}, {evidence.PredicateDeprecation, deprecation}} {
		c, err := evidence.NewClaim(m, item.predicate, scope, item.value, source, modDigest)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func clip(s string) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "\uFFFD")
	r := []rune(s)
	if len(r) > 500 {
		return string(r[:500])
	}
	return s
}
