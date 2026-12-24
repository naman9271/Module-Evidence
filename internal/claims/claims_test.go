package claims

import (
	"slices"
	"strings"
	"testing"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/acquire/depsdev"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/license"
)

var (
	mod     = evidence.Module{Ecosystem: "go", Path: "example.org/m", Version: "v1.0.0"}
	blob    = jsonx.Digest([]byte("blob"))
	version = evidence.Scope{Kind: evidence.ScopeModuleVersion}
	file    = evidence.Scope{Kind: evidence.ScopeArchiveFile, Path: "LICENSE"}
)

func make1(t *testing.T, p evidence.Predicate, scope evidence.Scope, source string, v evidence.ClaimValue) evidence.Claim {
	t.Helper()
	c, err := evidence.NewClaim(mod, p, scope, v, evidence.ClaimSource{Kind: evidence.SourceUserDocument, ID: source}, blob)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func detected(t *testing.T, path string, ids ...string) evidence.Claim {
	d := string(license.Detected)
	if len(ids) == 0 {
		d = string(license.Unidentified)
	}
	return make1(t, evidence.PredicateLicenseDetected, evidence.Scope{Kind: evidence.ScopeArchiveFile, Path: path}, license.DetectorID, evidence.ClaimValue{SPDXCandidates: ids, Determination: d})
}

func asserted(t *testing.T, scope evidence.Scope, source, expression string, ids ...string) evidence.Claim {
	return make1(t, evidence.PredicateLicenseAsserted, scope, source, evidence.ClaimValue{Expression: expression, SPDXCandidates: ids})
}

func TestCompare(t *testing.T) {
	head := evidence.Scope{Kind: evidence.ScopeRepositoryHead, Repository: "https://example.org/m"}
	origin := func(source, repo string) evidence.Claim {
		return make1(t, evidence.PredicateOrigin, version, source, evidence.ClaimValue{Repository: repo})
	}
	tag := make1(t, evidence.PredicateLicenseDeclared, file, "headers", evidence.ClaimValue{Expression: "ISC", SPDXCandidates: []string{"ISC"}})
	for _, c := range []struct {
		name   string
		claims []evidence.Claim
		want   []evidence.ComparisonStatus
	}{
		{"nothing", nil, nil},
		{"one claim", []evidence.Claim{detected(t, "LICENSE", "MIT")}, nil},
		{"two files are not compared", []evidence.Claim{detected(t, "LICENSE", "MIT"), detected(t, "sub/LICENSE", "ISC")}, nil},
		{"same scope, same id", []evidence.Claim{asserted(t, version, "a", "", "MIT"), asserted(t, version, "b", "", "MIT")}, []evidence.ComparisonStatus{evidence.Agreement, evidence.InsufficientEvidence, evidence.InsufficientEvidence}},
		{"T44 same scope, other id", []evidence.Claim{asserted(t, version, "a", "", "MIT"), asserted(t, version, "b", "", "ISC")}, []evidence.ComparisonStatus{evidence.Disagreement, evidence.InsufficientEvidence, evidence.InsufficientEvidence}},
		{"AND against OR", []evidence.Claim{asserted(t, version, "a", "MIT OR ISC", "ISC", "MIT"), asserted(t, version, "b", "MIT AND ISC", "ISC", "MIT")}, []evidence.ComparisonStatus{evidence.InsufficientEvidence, evidence.InsufficientEvidence, evidence.NotComparable}},
		{"same expression", []evidence.Claim{asserted(t, version, "a", "MIT OR ISC", "ISC", "MIT"), asserted(t, version, "b", "MIT OR ISC", "ISC", "MIT")}, []evidence.ComparisonStatus{evidence.Agreement, evidence.InsufficientEvidence, evidence.InsufficientEvidence}},
		{"undecided side", []evidence.Claim{asserted(t, file, "a", "", "MIT"), detected(t, "LICENSE")}, []evidence.ComparisonStatus{evidence.InsufficientEvidence}},
		{"tag in a file with one text", []evidence.Claim{tag, detected(t, "LICENSE", "MIT")}, []evidence.ComparisonStatus{evidence.Disagreement}},
		{"tag in a file with several texts", []evidence.Claim{tag, detected(t, "LICENSE", "Apache-2.0", "MIT")}, []evidence.ComparisonStatus{evidence.NotComparable}},
		{"file against version", []evidence.Claim{asserted(t, version, "a", "", "ISC"), detected(t, "LICENSE", "MIT")}, []evidence.ComparisonStatus{evidence.ScopeDifference}},
		{"T43 version against head", []evidence.Claim{asserted(t, version, "a", "", "MIT"), asserted(t, head, "b", "", "ISC")}, []evidence.ComparisonStatus{evidence.InsufficientEvidence, evidence.InsufficientEvidence, evidence.ScopeDifference}},
		{"assertion without local text", []evidence.Claim{asserted(t, version, "a", "", "MIT")}, []evidence.ComparisonStatus{evidence.InsufficientEvidence}},
		{"same repository", []evidence.Claim{origin("a", "https://example.org/m.git"), origin("b", "https://Example.org/m")}, []evidence.ComparisonStatus{evidence.Agreement}},
		{"other repository", []evidence.Claim{origin("a", "https://example.org/m"), origin("b", "https://example.org/n")}, []evidence.ComparisonStatus{evidence.Disagreement}},
		{"no repository", []evidence.Claim{origin("a", "https://example.org/m"), origin("b", "")}, []evidence.ComparisonStatus{evidence.InsufficientEvidence}},
	} {
		got, err := Compare(c.claims, nil)
		if err != nil {
			t.Fatal(err)
		}
		var statuses []evidence.ComparisonStatus
		for _, g := range got {
			statuses = append(statuses, g.Status)
			if g.Rationale == "" || g.ID == "" {
				t.Errorf("%s: %+v has no rationale or id", c.name, g)
			}
			if g.Status != evidence.Agreement && g.Topic == TopicLicense && g.SuggestedReview == "" {
				t.Errorf("%s: %s has no suggested review", c.name, g.Status)
			}
		}
		slices.Sort(statuses)
		if !slices.Equal(statuses, c.want) {
			t.Errorf("%s: %v, want %v", c.name, statuses, c.want)
		}
	}
}

func TestT44BothSidesAreKept(t *testing.T) {
	a, b := asserted(t, version, "a", "", "MIT"), asserted(t, version, "b", "", "ISC")
	got, err := Compare([]evidence.Claim{b, a}, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := slices.IndexFunc(got, func(c evidence.Comparison) bool { return c.Status == evidence.Disagreement })
	if n < 0 || !slices.Contains(got[n].ClaimIDs, a.ID) || !slices.Contains(got[n].ClaimIDs, b.ID) || !strings.Contains(got[n].Rationale, "MIT") || !strings.Contains(got[n].Rationale, "ISC") {
		t.Errorf("%+v", got)
	}
}

func TestSharedLineageIsReported(t *testing.T) {
	scoped := asserted(t, version, depsdev.SourceID, "", "MIT")
	got, err := Compare([]evidence.Claim{scoped, detected(t, "LICENSE", "MIT")}, nil)
	if err != nil || len(got) != 1 || !got[0].SharedLineage {
		t.Errorf("%+v %v", got, err)
	}
}

func TestScopeDifferenceNamesUnidentifiedTextAndHeaders(t *testing.T) {
	set := evidence.Scope{Kind: evidence.ScopeArchiveFileSet}
	headers := make1(t, evidence.PredicateLicenseDeclared, set, "headers", evidence.ClaimValue{Expression: "BUSL-1.1", SPDXCandidates: []string{"BUSL-1.1"}})
	known := make1(t, evidence.PredicateLicenseDeclared, set, "headers", evidence.ClaimValue{Expression: "MPL-2.0", SPDXCandidates: []string{"MPL-2.0"}})
	got, err := Compare([]evidence.Claim{asserted(t, version, "a", "", "MPL-2.0"), detected(t, "LICENSE"), detected(t, "docs/LICENSE", "MPL-2.0"), headers, known}, nil)
	if err != nil || len(got) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	for _, want := range []string{"the text of 1 archive file was not identified", "source file headers also declare BUSL-1.1, which a does not name"} {
		if !strings.Contains(got[0].Rationale, want) {
			t.Errorf("%q is missing from %q", want, got[0].Rationale)
		}
	}
	if !slices.Contains(got[0].ClaimIDs, headers.ID) || slices.Contains(got[0].ClaimIDs, known.ID) {
		t.Errorf("claim ids %v", got[0].ClaimIDs)
	}
}

func TestUnavailableSourceIsReported(t *testing.T) {
	got, err := Compare([]evidence.Claim{detected(t, "LICENSE", "MIT")}, []string{depsdev.SourceID})
	if err != nil || len(got) != 1 || got[0].Status != evidence.SourceUnavailable || !strings.Contains(got[0].Rationale, depsdev.SourceID) {
		t.Errorf("%+v %v", got, err)
	}
}

func TestCompareIsOrderIndependent(t *testing.T) {
	list := []evidence.Claim{asserted(t, version, "a", "", "MIT"), asserted(t, version, "b", "", "ISC"), detected(t, "LICENSE", "MIT"), detected(t, "x/COPYING", "GPL-2.0")}
	first, err := Compare(list, nil)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(list)
	second, err := Compare(list, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(first, second, func(a, b evidence.Comparison) bool { return a.ID == b.ID && a.Rationale == b.Rationale }) {
		t.Error("order of claims changes the result")
	}
}

const document = `{"schema_version":"0.1.0","kind":"assertions","source":{"id":"curated"},"assertions":[
{"path":"example.org/m","version":"v1.0.0","licenses":["mit","House-Licence"],"scope":{"kind":"module_version"}},
{"path":"example.org/m","version":"v1.0.0","expression":"mit or isc","scope":{"kind":"archive_file","path":"LICENSE"}},
{"path":"example.org/m","version":"v1.0.0","expression":"MIT OR","scope":{"kind":"archive_file","path":"COPYING"}},
{"path":"example.org/other","version":"v1.0.0","licenses":["ISC"],"scope":{"kind":"module_version"}}]}`

func TestAssertionClaims(t *testing.T) {
	got, err := AssertionClaims(mod, []byte(document), blob)
	if err != nil || len(got) != 3 {
		t.Fatalf("%d claims, %v", len(got), err)
	}
	if v := got[0].Value; !slices.Equal(v.SPDXCandidates, []string{"MIT"}) || !slices.Equal(v.OtherIDs, []string{"House-Licence"}) || got[0].Source.ID != "curated" {
		t.Errorf("%+v", got[0])
	}
	if v := got[1].Value; v.Expression != "MIT OR ISC" || !*v.Valid || v.RawText != "mit or isc" {
		t.Errorf("%+v", v)
	}
	if v := got[2].Value; *v.Valid || v.Expression != "" || v.RawText != "MIT OR" || v.SPDXCandidates != nil {
		t.Errorf("%+v", v)
	}
}

func TestDecodeAssertionsRejects(t *testing.T) {
	for name, change := range map[string][2]string{
		"unknown field":      {`"kind":"assertions"`, `"kind":"assertions","extra":1`},
		"duplicate key":      {`"kind":"assertions"`, `"kind":"assertions","kind":"assertions"`},
		"bad version":        {`"version":"v1.0.0","licenses":["mit"`, `"version":"latest","licenses":["mit"`},
		"unsupported schema": {`"0.1.0"`, `"9.0.0"`},
		"missing source":     {`"source":{"id":"curated"},`, ``},
	} {
		if _, err := DecodeAssertions([]byte(strings.Replace(document, change[0], change[1], 1))); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
