package diff_test

import (
	"slices"
	"testing"
	"time"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/diff"
	"github.com/naman9271/Module-Evidence/internal/testkit"
	"github.com/naman9271/Module-Evidence/internal/testkit/capture"
	"github.com/naman9271/Module-Evidence/internal/testkit/texts"
)

const path = "example.org/m"

func inspect(t *testing.T, srv *testkit.Server, version string, now time.Time, tune func(*config.Config)) *evidence.Report {
	t.Helper()
	cfg := srv.Config()
	if tune != nil {
		tune(&cfg)
	}
	i := capture.Inspector(t, cfg, func(o *inspector.Options) { o.Now = func() time.Time { return now } })
	return capture.Run(t, i, inspector.Request{Path: path, Version: version}).Report
}

func compare(t *testing.T, a, b []*evidence.Report) *evidence.Diff {
	t.Helper()
	digest := "sha256:" + "0000000000000000000000000000000000000000000000000000000000000000"
	d := diff.Compare(diff.Side{Digest: digest, Reports: a}, diff.Side{Digest: digest, Reports: b})
	data, err := evidence.Encode(d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.DecodeDiff(data); err != nil {
		t.Errorf("diff does not match its schema: %v", err)
	}
	return d
}

func server(t *testing.T) *testkit.Server {
	mit, isc := texts.License("MIT"), texts.License("ISC")
	return testkit.New(t,
		testkit.Module{Path: path, Version: "v1.0.0", Files: map[string]string{"go.mod": "module " + path + "\n", "LICENSE": mit}},
		testkit.Module{Path: path, Version: "v1.1.0", Files: map[string]string{"go.mod": "module " + path + "\n", "LICENSE": isc}},
		testkit.Module{Path: path, Version: "v1.2.0", Files: map[string]string{"go.mod": "module " + path + "\n", "main.go": "package m\n"}},
		testkit.Module{Path: path, Version: "v1.0.1", Files: map[string]string{"go.mod": "module " + path + "\n", "LICENSE": mit}},
	)
}

func TestT47ChangedVersion(t *testing.T) {
	srv := server(t)
	d := compare(t, []*evidence.Report{inspect(t, srv, "v1.0.0", capture.Now, nil)}, []*evidence.Report{inspect(t, srv, "v1.1.0", capture.Now, nil)})
	if len(d.Changed) != 1 || !d.Summary.Substantive || len(d.Added)+len(d.Removed) != 0 {
		t.Fatalf("%+v", d)
	}
	m := d.Changed[0]
	if m.Path != path || m.BeforeVersion != "v1.0.0" || m.AfterVersion != "v1.1.0" || !m.VersionChanged {
		t.Errorf("%+v", m)
	}
	n := slices.IndexFunc(m.Substantive, func(c evidence.ClaimChange) bool { return c.Predicate == evidence.PredicateLicenseDetected })
	if n < 0 || m.Substantive[n].Before[0].SPDXCandidates[0] != "MIT" || m.Substantive[n].After[0].SPDXCandidates[0] != "ISC" || m.Substantive[n].Scope.Path != "LICENSE" {
		t.Errorf("%+v", m.Substantive)
	}
}

func TestUpgradeWithoutLicenseChange(t *testing.T) {
	srv := server(t)
	d := compare(t, []*evidence.Report{inspect(t, srv, "v1.0.0", capture.Now, nil)}, []*evidence.Report{inspect(t, srv, "v1.0.1", capture.Now, nil)})
	for _, c := range d.Changed[0].Substantive {
		if c.Predicate == evidence.PredicateLicenseDetected || c.Predicate == evidence.PredicateZipHash {
			t.Errorf("unexpected change %+v", c)
		}
	}
}

func TestLostLicenseIsUnresolved(t *testing.T) {
	srv := server(t)
	d := compare(t, []*evidence.Report{inspect(t, srv, "v1.0.0", capture.Now, nil)}, []*evidence.Report{inspect(t, srv, "v1.2.0", capture.Now, nil)})
	if len(d.Changed[0].NewUnresolved) != 1 || len(d.Changed[0].Resolved) != 0 {
		t.Errorf("%+v", d.Changed[0])
	}
}

func TestLaterObservationIsNotSubstantive(t *testing.T) {
	srv := server(t)
	a := inspect(t, srv, "v1.0.0", capture.Now, nil)
	same := compare(t, []*evidence.Report{a}, []*evidence.Report{a})
	if same.Unchanged != 1 || same.Summary.Substantive || len(same.Changed) != 0 {
		t.Errorf("%+v", same)
	}
	d := compare(t, []*evidence.Report{a}, []*evidence.Report{inspect(t, srv, "v1.0.0", capture.Now.Add(time.Hour), nil)})
	if d.Summary.Substantive || len(d.Changed) != 1 || len(d.Changed[0].Observational) == 0 {
		t.Errorf("%+v", d)
	}
}

func TestSourceNotAskedIsNotARemovedClaim(t *testing.T) {
	srv := server(t)
	with := inspect(t, srv, "v1.0.0", capture.Now, func(c *config.Config) { c.Sources.Lifecycle = true })
	d := compare(t, []*evidence.Report{with}, []*evidence.Report{inspect(t, srv, "v1.0.0", capture.Now, nil)})
	if d.Summary.Substantive || len(d.Changed) != 1 || !slices.ContainsFunc(d.Changed[0].Observational, func(c evidence.FieldChange) bool { return c.Field == "inputs_available" }) {
		t.Errorf("%+v", d)
	}
	if len(d.PolicyChanges) == 0 {
		t.Error("the configuration change is not reported")
	}
}

func TestAddedAndRemovedModules(t *testing.T) {
	srv := server(t)
	a, b, c := inspect(t, srv, "v1.0.0", capture.Now, nil), inspect(t, srv, "v1.1.0", capture.Now, nil), inspect(t, srv, "v1.2.0", capture.Now, nil)
	d := compare(t, []*evidence.Report{a, b}, []*evidence.Report{b, c})
	if !slices.Equal(d.Added, []string{path + "@v1.2.0"}) || !slices.Equal(d.Removed, []string{path + "@v1.0.0"}) || d.Unchanged != 1 || !d.Summary.Substantive {
		t.Errorf("%+v", d)
	}
	if empty := compare(t, nil, []*evidence.Report{a}); len(empty.Added) != 1 {
		t.Errorf("%+v", empty)
	}
}
