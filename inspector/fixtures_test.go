package inspector_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/testkit"
	"github.com/naman9271/Module-Evidence/internal/testkit/capture"
)

func TestFixtureCatalogue(t *testing.T) {
	fixtures := testkit.Fixtures(t, capture.FixtureDir())
	if len(fixtures) < 35 {
		t.Fatalf("only %d fixtures", len(fixtures))
	}
	for _, f := range fixtures {
		t.Run(f.Name, func(t *testing.T) {
			if f.About == "" || len(f.Covers) == 0 {
				t.Fatal("fixture needs about and covers")
			}
			srv := f.Serve(t)
			i := capture.Inspector(t, f.Config(srv))
			res, err := i.Inspect(t.Context(), capture.Request(t, f))
			checkRequests(t, f, srv)
			if f.Expect.Error != "" {
				if err == nil || !strings.Contains(err.Error(), f.Expect.Error) {
					t.Fatalf("error = %v, want %q", err, f.Expect.Error)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			checkReport(t, f.Expect, res.Report)
			if _, err := evidence.DecodeReport(res.Data); err != nil {
				t.Fatalf("report does not decode: %v", err)
			}
		})
	}
}

func checkRequests(t *testing.T, f testkit.Fixture, srv *testkit.Server) {
	t.Helper()
	got := srv.Requests()
	if n := f.Expect.Requests; n != nil && len(got) != *n {
		t.Errorf("%d requests, want %d: %v", len(got), *n, got)
	}
	for _, want := range f.Expect.Requested {
		if !slices.Contains(got, want) {
			t.Errorf("no request for %s in %v", want, got)
		}
	}
}

func assuranceMap(t *testing.T, a evidence.Assurance) map[string]string {
	t.Helper()
	data, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func checkReport(t *testing.T, want testkit.Expect, r *evidence.Report) {
	t.Helper()
	if string(r.Run.Completion) != want.Completion {
		t.Errorf("completion = %s (%v, %v), want %s", r.Run.Completion, r.Run.IncompleteCause, r.IntegrityProblems(), want.Completion)
	}
	if want.Causes != nil && !slices.Equal(want.Causes, r.Run.IncompleteCause) {
		t.Errorf("causes = %v, want %v", r.Run.IncompleteCause, want.Causes)
	}
	if reason := r.Verifications[0].Reason; !strings.Contains(reason, want.Reason) {
		t.Errorf("zip check reason = %q, want %q", reason, want.Reason)
	}
	got := assuranceMap(t, r.Assurance)
	for k, v := range want.Assurance {
		if got[k] != v {
			t.Errorf("assurance.%s = %q, want %q", k, got[k], v)
		}
	}
	for check, status := range want.Verification {
		if s := statusOf(r, evidence.Check(check)); string(s) != status {
			t.Errorf("%s = %q, want %q", check, s, status)
		}
	}
	checkLicenses(t, want, r)
	checkComparisons(t, want, r)
	for name, status := range want.Lifecycle {
		c := claim(t, r, evidence.Predicate("lifecycle."+name), "")
		if c.Value.Status != status || c.Scope.ControllingVersion != want.Controlling {
			t.Errorf("%s = %s through %s, want %s through %s", name, c.Value.Status, c.Scope.ControllingVersion, status, want.Controlling)
		}
	}
	if want.ClaimsWithheld {
		for _, c := range r.Claims {
			if c.Predicate != evidence.PredicateZipHash && c.Predicate != evidence.PredicateModHash {
				t.Errorf("claim %s survived a failed integrity check", c.Predicate)
			}
		}
	}
	if r.LicenseConclusion != evidence.NoAssertion {
		t.Errorf("license_conclusion = %q", r.LicenseConclusion)
	}
}

func checkLicenses(t *testing.T, want testkit.Expect, r *evidence.Report) {
	t.Helper()
	for path, ids := range want.Detected {
		c := claim(t, r, evidence.PredicateLicenseDetected, path)
		if !slices.Equal(c.Value.SPDXCandidates, ids) || c.Value.Determination != "detected" {
			t.Errorf("%s: %s %v, want detected %v", path, c.Value.Determination, c.Value.SPDXCandidates, ids)
		}
		if c.Scope.Kind != evidence.ScopeArchiveFile || len(c.Evidence) != 1 {
			t.Errorf("%s: scope %v evidence %v", path, c.Scope, c.Evidence)
		}
	}
	for path, d := range want.Determination {
		if c := claim(t, r, evidence.PredicateLicenseDetected, path); c.Value.Determination != d {
			t.Errorf("%s: determination %q, want %q", path, c.Value.Determination, d)
		}
	}
	for path, role := range want.Roles {
		if c := claim(t, r, evidence.PredicateFilePresent, path); c.Value.Role != role {
			t.Errorf("%s: role %q, want %q", path, c.Value.Role, role)
		}
	}
	for path, state := range want.Inheritance {
		if c := claim(t, r, evidence.PredicateFilePresent, path); c.Value.RepositoryRootInheritance != state {
			t.Errorf("%s: inheritance %q, want %q", path, c.Value.RepositoryRootInheritance, state)
		}
	}
	var valid, invalid []string
	for _, c := range r.Claims {
		if c.Predicate != evidence.PredicateLicenseDeclared {
			continue
		}
		if *c.Value.Valid {
			valid = append(valid, c.Value.Expression)
		} else {
			invalid = append(invalid, c.Value.RawText)
		}
	}
	if want.Declared != nil && !slices.Equal(valid, want.Declared) {
		t.Errorf("declared = %v, want %v", valid, want.Declared)
	}
	if want.InvalidDecl != nil && !slices.Equal(invalid, want.InvalidDecl) {
		t.Errorf("invalid declarations = %v, want %v", invalid, want.InvalidDecl)
	}
	if want.NoExpression && len(valid)+len(invalid) > 0 {
		t.Errorf("an expression was invented: %v %v", valid, invalid)
	}
}

func checkComparisons(t *testing.T, want testkit.Expect, r *evidence.Report) {
	t.Helper()
	var got []string
	for _, c := range r.Comparisons {
		got = append(got, c.Topic+"="+string(c.Status))
	}
	for _, w := range want.Comparisons {
		if !slices.Contains(got, w) {
			t.Errorf("comparisons %v lack %s", got, w)
		}
	}
	for _, w := range want.NotComparisons {
		if slices.Contains(got, w) {
			t.Errorf("comparisons %v must not contain %s", got, w)
		}
	}
}

func statusOf(r *evidence.Report, check evidence.Check) evidence.Status {
	for _, v := range r.Verifications {
		if v.Check == check {
			return v.Status
		}
	}
	return ""
}

func claim(t *testing.T, r *evidence.Report, p evidence.Predicate, path string) evidence.Claim {
	t.Helper()
	for _, c := range r.Claims {
		if c.Predicate == p && c.Scope.Path == path {
			return c
		}
	}
	t.Fatalf("no %s claim for %q", p, path)
	return evidence.Claim{}
}
