package depsdev

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
)

const response1 = `{"versionKey":{"system":"GO","name":"github.com/Masterminds/semver/v3","version":"v3.2.1"},"purl":"pkg:golang/x","publishedAt":"2023-04-10T00:00:00Z","isDefault":false,
"licenses":["MIT","non-standard"],"advisoryKeys":[],"links":[{"label":"SOURCE_REPO","url":"https://user:pw@github.com/Masterminds/semver?token=1"},{"label":"HOMEPAGE","url":"https://example.org"}],"futureField":{"x":1}}`

var mod = evidence.Module{Ecosystem: "go", Path: "github.com/Masterminds/semver/v3", Version: "v3.2.1"}

func TestVersionURL(t *testing.T) {
	got := VersionURL(DefaultURL+"/", identity.Ref{Path: mod.Path, Version: "v3.2.1+incompatible"})
	if got != "https://api.deps.dev/v3/systems/go/packages/github.com%2FMasterminds%2Fsemver%2Fv3/versions/v3.2.1%2Bincompatible" {
		t.Error(got)
	}
}

func TestClaims(t *testing.T) {
	list, err := Claims(mod, []byte(response1), jsonx.Digest([]byte(response1)))
	if err != nil || len(list) != 2 {
		t.Fatalf("%+v %v", list, err)
	}
	if v := list[0]; !slices.Equal(v.Value.SPDXCandidates, []string{"MIT"}) || !slices.Equal(v.Value.OtherIDs, []string{"non-standard"}) || v.Value.Expression != "" || v.Scope.Kind != evidence.ScopeModuleVersion {
		t.Errorf("%+v", v)
	}
	if repo := list[1].Value.Repository; strings.Contains(repo, "pw") || strings.Contains(repo, "token") || !strings.HasPrefix(repo, "https://github.com/Masterminds/semver") {
		t.Errorf("repository = %q", repo)
	}
	empty := strings.Replace(response1, `["MIT","non-standard"]`, `[]`, 1)
	if list, err = Claims(mod, []byte(empty), jsonx.Digest([]byte(empty))); err != nil || list[0].Value.Status != "none_reported" {
		t.Errorf("%+v %v", list, err)
	}
}

func TestClaimsRejectsOtherModules(t *testing.T) {
	for _, bad := range []string{
		"", "[]", "<html>", `{"versionKey":{}}`,
		strings.Replace(response1, "v3.2.1", "v3.2.2", 1),
		strings.Replace(response1, "Masterminds/semver/v3", "masterminds/semver/v3", 1),
		strings.Replace(response1, `"GO"`, `"NPM"`, 1),
	} {
		if _, err := Claims(mod, []byte(bad), jsonx.Digest(nil)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%.40q: %v", bad, err)
		}
	}
}
