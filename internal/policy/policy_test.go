package policy_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/policy"
	"github.com/naman9271/Module-Evidence/internal/testkit/capture"
)

func evaluate(t *testing.T, cfg config.Config, reports []*evidence.Report, opts policy.Options) *evidence.PolicyResult {
	t.Helper()
	if opts.Now.IsZero() {
		opts.Now = capture.Now
	}
	res, err := policy.Evaluate(reports, nil, cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	data, err := evidence.Encode(res)
	if err != nil {
		t.Fatal(err)
	}
	if opts.EvidenceDigest != "" {
		if _, err := evidence.DecodePolicyResult(data); err != nil {
			t.Errorf("result does not match its schema: %v", err)
		}
	}
	return res
}

func rules(res *evidence.PolicyResult) []string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, f.Rule+"="+f.Action)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestRules(t *testing.T) {
	strict := config.Strict()
	for _, c := range []struct {
		fixture string
		cfg     config.Config
		outcome evidence.PolicyOutcome
		rule    string
		hard    bool
	}{
		{"root-mit", strict, evidence.PolicyPass, "", false},
		{"no-license", config.Default(), evidence.PolicyReview, policy.RuleLicenseUnknown, false},
		{"custom-license", config.Default(), evidence.PolicyReview, policy.RuleLicenseUnknown, false},
		{"source-disagreement", config.Default(), evidence.PolicyReview, "", false},
		{"later-retraction", config.Default(), evidence.PolicyReview, policy.RuleRetracted, false},
		{"later-deprecation", config.Default(), evidence.PolicyPass, policy.RuleDeprecated, false},
		{"log-mismatch", config.Default(), evidence.PolicyFail, policy.RuleHashMismatch, true},
		{"gosum-conflict", strict, evidence.PolicyFail, policy.RuleHashMismatch, true},
		{"zip-duplicate", config.Default(), evidence.PolicyFail, policy.RuleStructure, true},
		{"manifest-differs", strict, evidence.PolicyFail, policy.RuleManifestMismatch, false},
		{"log-absent", config.Default(), evidence.PolicyFail, policy.RuleIncomplete, false},
		{"log-absent", strict, evidence.PolicyFail, policy.RuleLogRequired, false},
	} {
		res := evaluate(t, c.cfg, capture.Reports(t, c.fixture), policy.Options{})
		found := c.rule == "" || slices.ContainsFunc(res.Findings, func(f evidence.Finding) bool { return f.Rule == c.rule })
		if res.Outcome != c.outcome || !found || res.IntegrityFailure != c.hard {
			t.Errorf("%s under %s: %s %v hard=%v, want %s with %q hard=%v", c.fixture, c.cfg.Name, res.Outcome, rules(res), res.IntegrityFailure, c.outcome, c.rule, c.hard)
		}
	}
}

func exception(match config.Match, expires string) config.Exception {
	return config.Exception{Match: &match, Reason: "read by the team", Owner: "team", Created: "2025-12-01", Expires: expires}
}

func TestT48ExpiredException(t *testing.T) {
	reports := capture.Reports(t, "no-license")
	cfg := config.Default()
	cfg.License.Unknown = config.Fail
	cfg.Exceptions = []config.Exception{exception(config.Match{Rule: policy.RuleLicenseUnknown, Module: reports[0].Module.Path}, "2026-01-31")}
	active := evaluate(t, cfg, reports, policy.Options{Now: time.Date(2026, 1, 31, 12, 0, 0, 0, time.UTC)})
	if active.Outcome != evidence.PolicyPass || active.Findings[0].State != evidence.FindingExcepted || !strings.Contains(active.Findings[0].Exception, "team") {
		t.Errorf("%+v", active)
	}
	late := evaluate(t, cfg, reports, policy.Options{Now: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)})
	if late.Outcome != evidence.PolicyFail || len(late.ExpiredExceptions) != 1 || late.Findings[0].State != evidence.FindingOpen {
		t.Errorf("%+v", late)
	}
}

func TestExceptionFromTheFutureHasNoEffect(t *testing.T) {
	reports := capture.Reports(t, "no-license")
	cfg := config.Default()
	cfg.License.Unknown = config.Fail
	cfg.Exceptions = []config.Exception{exception(config.Match{Rule: policy.RuleLicenseUnknown, Module: reports[0].Module.Path}, "2026-01-31")}
	early := evaluate(t, cfg, reports, policy.Options{Now: time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC)})
	if early.Outcome != evidence.PolicyFail || early.Findings[0].State != evidence.FindingOpen || len(early.UnusedExceptions) != 1 {
		t.Errorf("%+v", early)
	}
}

func TestExceptionsAreNarrow(t *testing.T) {
	reports := capture.Reports(t, "no-license")
	for name, m := range map[string]config.Match{
		"other module":  {Rule: policy.RuleLicenseUnknown, Module: "example.org/other"},
		"other version": {Rule: policy.RuleLicenseUnknown, Module: reports[0].Module.Path, Version: "v9.0.0"},
		"other rule":    {Rule: policy.RuleRetracted, Module: reports[0].Module.Path},
		"other scope":   {Rule: policy.RuleLicenseUnknown, Module: reports[0].Module.Path, Scope: "x"},
	} {
		cfg := config.Default()
		cfg.Exceptions = []config.Exception{exception(m, "2027-01-01")}
		res := evaluate(t, cfg, reports, policy.Options{})
		if res.Findings[0].State != evidence.FindingOpen || len(res.UnusedExceptions) != 1 {
			t.Errorf("%s: %+v", name, res)
		}
	}
	cfg := config.Default()
	first := evaluate(t, cfg, reports, policy.Options{})
	cfg.Exceptions = []config.Exception{{Finding: first.Findings[0].ID, Reason: "r", Owner: "o", Created: "2026-01-01", Expires: "2027-01-01"}}
	if res := evaluate(t, cfg, reports, policy.Options{}); res.Findings[0].State != evidence.FindingExcepted {
		t.Errorf("exception by finding id: %+v", res)
	}
}

func TestIntegrityFailuresCannotBeWaived(t *testing.T) {
	reports := capture.Reports(t, "log-mismatch")
	cfg := config.Default()
	cfg.Exceptions = []config.Exception{exception(config.Match{Rule: policy.RuleHashMismatch, Module: reports[0].Module.Path}, "2027-01-01")}
	res := evaluate(t, cfg, reports, policy.Options{Baseline: reports})
	if res.Outcome != evidence.PolicyFail || !res.IntegrityFailure || res.Findings[0].State != evidence.FindingOpen {
		t.Errorf("%+v", res)
	}
}

func TestBaselineHidesKnownFindingsOnly(t *testing.T) {
	cfg := config.Default()
	cfg.License.Unknown = config.Fail
	old, all := capture.Reports(t, "no-license"), capture.Reports(t, "no-license", "custom-license")
	res := evaluate(t, cfg, all, policy.Options{Baseline: old})
	states := map[evidence.FindingState]int{}
	for _, f := range res.Findings {
		if f.Rule == policy.RuleLicenseUnknown {
			states[f.State]++
		}
	}
	if res.Outcome != evidence.PolicyFail || states[evidence.FindingBaselined] != 1 || states[evidence.FindingOpen] != 1 {
		t.Errorf("%s %v", res.Outcome, states)
	}
}

func TestReplayAndCompletenessRequirements(t *testing.T) {
	cfg := config.Default()
	cfg.Verification.RequireOfflineReplay = true
	reports := capture.Reports(t, "root-mit")
	if res := evaluate(t, cfg, reports, policy.Options{Level: evidence.L0}); res.Outcome != evidence.PolicyFail || res.Findings[0].Rule != policy.RuleReplay {
		t.Errorf("%+v", res)
	}
	if res := evaluate(t, cfg, reports, policy.Options{Level: evidence.L2}); res.Outcome != evidence.PolicyPass {
		t.Errorf("%+v", res)
	}
	missing := []evidence.Attempt{{Path: "example.org/x", Version: "v1.0.0", Status: evidence.Incomplete, Reason: "gone"}}
	res, err := policy.Evaluate(reports, missing, config.Strict(), policy.Options{Now: capture.Now})
	if err != nil || res.Outcome != evidence.PolicyFail || !res.Incomplete {
		t.Errorf("%+v %v", res, err)
	}
}

func TestResultIsNotALegalConclusion(t *testing.T) {
	res := evaluate(t, config.Default(), capture.Reports(t, "root-mit", "no-license", "source-disagreement"), policy.Options{})
	for _, f := range res.Findings {
		for _, word := range []string{"compliant", "approved", "safe to use", "legal advice"} {
			if strings.Contains(strings.ToLower(f.Message), word) {
				t.Errorf("finding says %q: %s", word, f.Message)
			}
		}
	}
}
