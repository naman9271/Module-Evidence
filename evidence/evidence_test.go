package evidence_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/testkit"
	"github.com/naman9271/Module-Evidence/internal/testkit/capture"
)

var mod = evidence.Module{Ecosystem: "go", Path: "example.org/m", Version: "v1.0.0"}

func newClaim(t *testing.T, m evidence.Module, v evidence.ClaimValue, ev ...string) evidence.Claim {
	t.Helper()
	c, err := evidence.NewClaim(m, evidence.PredicateLicenseDetected, evidence.Scope{Kind: evidence.ScopeArchiveFile, Path: "LICENSE"}, v, evidence.ClaimSource{Kind: evidence.SourceDetector, ID: "d", Version: "1"}, ev...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestT28ClaimIDIgnoresOrder(t *testing.T) {
	a, b := jsonx.Digest([]byte("a")), jsonx.Digest([]byte("b"))
	x := newClaim(t, mod, evidence.ClaimValue{SPDXCandidates: []string{"MIT", "ISC", "MIT"}}, a, b)
	y := newClaim(t, mod, evidence.ClaimValue{SPDXCandidates: []string{"ISC", "MIT"}}, b, a, a)
	if x.ID != y.ID || !evidence.ValidDigest(x.ID) {
		t.Errorf("%s != %s", x.ID, y.ID)
	}
	withPURL := mod
	withPURL.PURL = "pkg:golang/example.org/m@v1.0.0"
	if z := newClaim(t, withPURL, evidence.ClaimValue{SPDXCandidates: []string{"ISC", "MIT"}}, a, b); z.ID != x.ID {
		t.Error("the derived package URL is part of the identity")
	}
}

func TestClaimIDFollowsContent(t *testing.T) {
	a, b := jsonx.Digest([]byte("a")), jsonx.Digest([]byte("b"))
	base := newClaim(t, mod, evidence.ClaimValue{SPDXCandidates: []string{"MIT"}}, a)
	other := mod
	other.Version = "v1.0.1"
	changed := base
	changed.Source.Version = "2"
	id, err := evidence.ClaimID(mod, changed)
	if err != nil {
		t.Fatal(err)
	}
	scoped := base
	scoped.Scope.Path = "COPYING"
	scopedID, err := evidence.ClaimID(mod, scoped)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{base.ID, id, scopedID, newClaim(t, other, base.Value, a).ID, newClaim(t, mod, base.Value, b).ID, newClaim(t, mod, evidence.ClaimValue{SPDXCandidates: []string{"ISC"}}, a).ID}
	slices.Sort(ids)
	if len(slices.Compact(ids)) != 6 {
		t.Error("different content gives the same claim id")
	}
}

func TestClaimIDGolden(t *testing.T) {
	c := newClaim(t, mod, evidence.ClaimValue{SPDXCandidates: []string{"MIT"}, Determination: "detected"}, jsonx.Digest([]byte("a")))
	const want = "sha256:e9731e5447f6762c80da5987f4b2234bd9bebe3332307deac6cb2d43c687878a"
	if c.ID != want {
		t.Errorf("claim id = %s, want %s; a change here breaks every published id", c.ID, want)
	}
}

func TestT28T29RepeatedAnalysis(t *testing.T) {
	f := testkit.FixtureNamed(t, capture.FixtureDir(), "source-agreement")
	srv := f.Serve(t)
	run := func(now time.Time) *inspector.Result {
		i := capture.Inspector(t, f.Config(srv), func(o *inspector.Options) { o.Now = func() time.Time { return now } })
		return capture.Run(t, i, capture.Request(t, f))
	}
	first, second := run(capture.Now), run(capture.Now.Add(24*time.Hour))
	if first.Report.SemanticDigest != second.Report.SemanticDigest || !slices.Equal(evidence.ClaimIDs(first.Report.Claims), evidence.ClaimIDs(second.Report.Claims)) {
		t.Error("claims depend on the time of observation")
	}
	if first.Digest == second.Digest || first.Report.Observations[0].ObservedAt.Equal(second.Report.Observations[0].ObservedAt) {
		t.Error("observations are not distinct")
	}
}

func edited(t *testing.T, data []byte, change func(*evidence.Report)) []byte {
	t.Helper()
	r := new(evidence.Report)
	if err := json.Unmarshal(data, r); err != nil {
		t.Fatal(err)
	}
	change(r)
	out, err := evidence.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestReportValidation(t *testing.T) {
	good := capture.Fixture(t, "source-agreement").Data
	if _, err := evidence.DecodeReport(good); err != nil {
		t.Fatal(err)
	}
	unknown := jsonx.Digest([]byte("unknown"))
	h1 := "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	verification := func(r *evidence.Report, c evidence.Check) *evidence.Verification {
		for i := range r.Verifications {
			if r.Verifications[i].Check == c {
				return &r.Verifications[i]
			}
		}
		t.Fatalf("no %s check", c)
		return nil
	}
	for name, change := range map[string]func(*evidence.Report){
		"conclusion":              func(r *evidence.Report) { r.LicenseConclusion = "MIT" },
		"kind":                    func(r *evidence.Report) { r.Kind = "other" },
		"module":                  func(r *evidence.Report) { r.Module.Version = "v9.9.9" },
		"purl":                    func(r *evidence.Report) { r.Module.PURL = "pkg:golang/example.org/other@v1.0.0" },
		"claim content":           func(r *evidence.Report) { r.Claims[0].Value.Status = "changed" },
		"claim removed":           func(r *evidence.Report) { r.Claims = r.Claims[1:] },
		"claim repeated":          func(r *evidence.Report) { r.Claims = append(r.Claims, r.Claims[0]) },
		"claim subject":           func(r *evidence.Report) { r.Claims[0].Subject = "example.org/x@v1.0.0" },
		"semantic digest":         func(r *evidence.Report) { r.SemanticDigest = unknown },
		"artifact removed":        func(r *evidence.Report) { r.Artifacts = nil },
		"artifact id":             func(r *evidence.Report) { r.Artifacts[0].ID = "sha256:short" },
		"observation claim":       func(r *evidence.Report) { r.Observations[0].ClaimID = unknown },
		"observation source":      func(r *evidence.Report) { r.Observations[0].AcquisitionID = "acq-none" },
		"no observations":         func(r *evidence.Report) { r.Observations = []evidence.Observation{} },
		"acquisition artifact":    func(r *evidence.Report) { r.Acquisitions[0].ArtifactID = unknown },
		"repeated acquisition":    func(r *evidence.Report) { r.Acquisitions = append(r.Acquisitions, r.Acquisitions[0]) },
		"comparison status":       func(r *evidence.Report) { r.Comparisons[0].Status = evidence.Disagreement },
		"comparison claim":        func(r *evidence.Report) { r.Comparisons[0].ClaimIDs[0] = unknown },
		"assurance":               func(r *evidence.Report) { r.Assurance.ZipVsBaseline = "match" },
		"claimed match":           func(r *evidence.Report) { verification(r, evidence.CheckSumDBZip).Expected = h1 },
		"claimed mismatch":        func(r *evidence.Report) { verification(r, evidence.CheckSumDBZip).Status = evidence.StatusMismatch },
		"other hash":              func(r *evidence.Report) { v := verification(r, evidence.CheckSumDBZip); v.Expected, v.Actual = h1, h1 },
		"verification artifact":   func(r *evidence.Report) { verification(r, evidence.CheckSumDBZip).ArtifactID = unknown },
		"completion":              func(r *evidence.Report) { r.Run.Completion = evidence.Rejected },
		"unexplained incomplete":  func(r *evidence.Report) { r.Run.Completion = evidence.Incomplete },
		"hidden incomplete cause": func(r *evidence.Report) { r.Run.IncompleteCause = []string{"x"} },
	} {
		if _, err := evidence.DecodeReport(edited(t, good, change)); !errors.Is(err, evidence.ErrInvalidDocument) {
			t.Errorf("%s: %v, want ErrInvalidDocument", name, err)
		}
	}
}

func TestT34SchemaVersions(t *testing.T) {
	good := string(capture.Fixture(t, "root-mit").Data)
	swap := func(v string) []byte {
		return []byte(strings.Replace(good, `"schema_version": "0.1.0"`, `"schema_version": "`+v+`"`, 1))
	}
	for _, v := range []string{"1.0.0", "0.2.0", "2.1.0", "", "x"} {
		_, err := evidence.DecodeReport(swap(v))
		if err == nil {
			t.Errorf("schema version %q was accepted", v)
		}
		if (v == "1.0.0" || v == "2.1.0") && (!errors.Is(err, evidence.ErrUnsupportedSchema) || !strings.Contains(err.Error(), "major version "+v[:1])) {
			t.Errorf("%s: %v", v, err)
		}
	}
}

func TestReportsRejectUnknownFields(t *testing.T) {
	good := string(capture.Fixture(t, "root-mit").Data)
	if _, err := evidence.DecodeReport([]byte(strings.Replace(good, `"kind": "module_report"`, `"kind": "module_report", "verified": true`, 1))); err == nil {
		t.Error("an unknown field was accepted")
	}
	extended := strings.Replace(good, `"kind": "module_report"`, `"kind": "module_report", "extensions": {"example.org:note": {"a": 1}}`, 1)
	r, err := evidence.DecodeReport([]byte(extended))
	if err != nil || len(r.Extensions) != 1 {
		t.Errorf("%v", err)
	}
}

func TestValidHashes(t *testing.T) {
	for s, want := range map[string]bool{
		jsonx.Digest(nil): true, "sha256:" + strings.Repeat("A", 64): false, "sha256:" + strings.Repeat("g", 64): false, strings.Repeat("a", 64): false, "": false,
	} {
		if evidence.ValidDigest(s) != want {
			t.Errorf("ValidDigest(%q)", s)
		}
	}
	for s, want := range map[string]bool{
		"h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=": true, "h1:AAAA": false, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=": false,
	} {
		if evidence.ValidGoH1(s) != want {
			t.Errorf("ValidGoH1(%q)", s)
		}
	}
}

func FuzzDecodeReport(f *testing.F) {
	f.Add(capture.Fixture(f, "root-mit").Data)
	f.Add([]byte(`{"schema_version":"0.1.0","kind":"module_report"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := evidence.DecodeReport(data)
		if err != nil {
			return
		}
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
	})
}
