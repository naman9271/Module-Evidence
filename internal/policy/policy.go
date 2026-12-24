package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/claims"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/license"
	"github.com/naman9271/Module-Evidence/internal/version"
)

const (
	ClassIntegrity    = "integrity"
	ClassCompleteness = "completeness"
	ClassLicense      = "license"
	ClassLifecycle    = "lifecycle"
	ClassReplay       = "replay"

	RuleHashMismatch     = "integrity.hash_mismatch"
	RuleLogAuth          = "integrity.log_authentication_failed"
	RuleStructure        = "integrity.invalid_artifact"
	RuleLogRequired      = "integrity.authenticated_log_required"
	RuleManifestMismatch = "integrity.manifest_mismatch"
	RuleIncomplete       = "collection.incomplete"
	RuleReplay           = "replay.not_available"
	RuleLicenseUnknown   = "license.unknown"
	RuleLicenseConflict  = "license.same_scope_disagreement"
	RuleMissingNotice    = "license.notice_not_observed"
	RuleRetracted        = "lifecycle.retracted"
	RuleDeprecated       = "lifecycle.deprecated"
)

type Options struct {
	Now            time.Time
	EvidenceDigest string
	Baseline       []*evidence.Report
	BaselineDigest string
	Level          evidence.ReplayLevel
}

type evaluator struct {
	cfg      config.Config
	report   *evidence.Report
	findings []evidence.Finding
	err      error
}

func Evaluate(reports []*evidence.Report, attempts []evidence.Attempt, cfg config.Config, opts Options) (*evidence.PolicyResult, error) {
	digest, err := cfg.Digest()
	if err != nil {
		return nil, err
	}
	res := &evidence.PolicyResult{
		SchemaVersion:     evidence.SchemaVersion,
		Kind:              evidence.KindPolicyResult,
		ToolVersion:       version.Tool,
		PolicyName:        cfg.Name,
		PolicyDigest:      digest,
		EvaluatedAt:       opts.Now.UTC(),
		EvidenceDigest:    opts.EvidenceDigest,
		BaselineDigest:    opts.BaselineDigest,
		Findings:          []evidence.Finding{},
		ExpiredExceptions: []string{},
		UnusedExceptions:  []string{},
	}
	findings, err := collect(reports, cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Verification.RequireOfflineReplay && opts.Level != evidence.L2 && opts.Level != evidence.L3 {
		f, err := newFinding(RuleReplay, ClassReplay, config.Fail, "bundle", "", fmt.Sprintf("policy requires offline replay; the evidence offers %s", opts.Level), nil)
		if err != nil {
			return nil, err
		}
		findings = append(findings, f)
	}
	missing, err := missingReports(reports, attempts, cfg)
	if err != nil {
		return nil, err
	}
	findings = append(findings, missing...)
	known, err := collect(opts.Baseline, cfg)
	if err != nil {
		return nil, err
	}
	applyBaseline(findings, known)
	applyExceptions(res, findings, cfg.Exceptions, opts.Now)
	slices.SortFunc(findings, func(a, b evidence.Finding) int {
		return strings.Compare(a.Module+"\x00"+a.Rule+"\x00"+a.Scope+a.ID, b.Module+"\x00"+b.Rule+"\x00"+b.Scope+b.ID)
	})
	res.Findings = append(res.Findings, findings...)
	for _, r := range reports {
		res.Incomplete = res.Incomplete || r.Run.Completion == evidence.Incomplete
	}
	for _, a := range attempts {
		res.Incomplete = res.Incomplete || a.Status == evidence.Incomplete
	}
	summarize(res)
	return res, nil
}

func summarize(res *evidence.PolicyResult) {
	res.Outcome = evidence.PolicyPass
	for _, f := range res.Findings {
		if f.Class == ClassIntegrity && isHard(f.Rule) {
			res.IntegrityFailure = true
		}
		if f.State != evidence.FindingOpen {
			continue
		}
		switch config.Action(f.Action) {
		case config.Fail:
			res.Outcome = evidence.PolicyFail
		case config.Review:
			if res.Outcome == evidence.PolicyPass {
				res.Outcome = evidence.PolicyReview
			}
		}
	}
}

func isHard(rule string) bool {
	return rule == RuleHashMismatch || rule == RuleLogAuth || rule == RuleStructure
}

func newFinding(rule, class string, action config.Action, module, scope, message string, claimIDs []string) (evidence.Finding, error) {
	id, err := jsonx.DigestOf(map[string]string{"projection": "finding-v1", "rule": rule, "module": module, "scope": scope})
	if claimIDs == nil {
		claimIDs = []string{}
	}
	return evidence.Finding{
		ID: id, Rule: rule, Class: class, Action: string(action), Module: module, Scope: scope, Message: message,
		ClaimIDs: claimIDs, State: evidence.FindingOpen,
	}, err
}

func collect(reports []*evidence.Report, cfg config.Config) ([]evidence.Finding, error) {
	var out []evidence.Finding
	for _, r := range reports {
		e := &evaluator{cfg: cfg, report: r}
		e.integrity()
		e.completeness()
		e.licenses()
		e.lifecycle()
		if e.err != nil {
			return nil, e.err
		}
		out = append(out, e.findings...)
	}
	return out, nil
}

func missingReports(reports []*evidence.Report, attempts []evidence.Attempt, cfg config.Config) ([]evidence.Finding, error) {
	if !cfg.Verification.RequireCompleteCollection {
		return nil, nil
	}
	have := make(map[string]bool)
	for _, r := range reports {
		have[r.Module.String()] = true
	}
	var out []evidence.Finding
	for _, a := range attempts {
		name := a.Path + "@" + a.Version
		if have[name] {
			continue
		}
		f, err := newFinding(RuleIncomplete, ClassCompleteness, config.Fail, name, "", "no report was collected: "+a.Reason, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func (e *evaluator) add(rule, class string, action config.Action, scope, message string, claimIDs ...string) {
	if action == config.Ignore || e.err != nil {
		return
	}
	f, err := newFinding(rule, class, action, e.report.Module.String(), scope, message, claimIDs)
	if err != nil {
		e.err = err
		return
	}
	e.findings = append(e.findings, f)
}

func (e *evaluator) integrity() {
	mismatch := config.Review
	if e.cfg.Verification.FailOnHashMismatch {
		mismatch = config.Fail
	}
	for _, v := range e.report.Verifications {
		scope := string(v.Check)
		switch {
		case v.Check == evidence.CheckManifestInZip:
			if v.Status == evidence.StatusMismatch {
				e.add(RuleManifestMismatch, ClassIntegrity, e.cfg.Verification.ManifestMismatch, scope, v.Reason)
			}
		case v.Check == evidence.CheckManifestModule:
		case v.Status == evidence.StatusMismatch:
			e.add(RuleHashMismatch, ClassIntegrity, mismatch, scope, fmt.Sprintf("%s: expected %s, found %s. %s", v.Check, orUnknown(v.Expected), orUnknown(v.Actual), v.Reason))
		case v.Status == evidence.StatusAuthenticationFailed:
			e.add(RuleLogAuth, ClassIntegrity, config.Fail, scope, "the checksum log response could not be authenticated: "+v.Reason)
		case v.Status == evidence.StatusInvalid:
			e.add(RuleStructure, ClassIntegrity, config.Fail, scope, v.Reason)
		}
		if !e.cfg.Verification.RequireAuthenticatedPublicSumDB || v.Check != evidence.CheckSumDBZip && v.Check != evidence.CheckSumDBMod {
			continue
		}
		switch v.Status {
		case evidence.StatusUnavailable, evidence.StatusNotChecked:
			e.add(RuleLogRequired, ClassIntegrity, config.Fail, scope, fmt.Sprintf("policy requires an authenticated log match, but %s is %s: %s", v.Check, v.Status, v.Reason))
		case evidence.StatusExcludedByPolicy:
			e.add(RuleLogRequired, ClassIntegrity, config.Review, scope, "the module is excluded from the public checksum log by policy")
		}
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func (e *evaluator) completeness() {
	if e.report.Run.Completion == evidence.Incomplete && e.cfg.Verification.RequireCompleteCollection {
		e.add(RuleIncomplete, ClassCompleteness, config.Fail, "", "collection is incomplete: "+strings.Join(e.report.Run.IncompleteCause, ", "))
	}
}

func (e *evaluator) licenses() {
	if e.report.Run.Completion == evidence.Rejected {
		return
	}
	var detected []string
	apache, notice := "", false
	for _, c := range e.report.Claims {
		switch c.Predicate {
		case evidence.PredicateLicenseDetected:
			detected = append(detected, c.ID)
			if !strings.Contains(c.Scope.Path, "/") && slices.Contains(c.Value.SPDXCandidates, "Apache-2.0") {
				apache = c.ID
			}
		case evidence.PredicateFilePresent:
			notice = notice || c.Value.Role == string(license.RoleNotice)
		}
	}
	if state := e.report.Assurance.LicenseEvidence; state != "detected" {
		e.add(RuleLicenseUnknown, ClassLicense, e.cfg.License.Unknown, "", "licence evidence is "+state+"; this is not a statement that no licence applies", detected...)
	}
	for _, c := range e.report.Comparisons {
		if c.Topic == claims.TopicLicense && c.Status == evidence.Disagreement {
			e.add(RuleLicenseConflict, ClassLicense, e.cfg.License.SameScopeDisagreement, conflictScope(e.report, c), c.Rationale, c.ClaimIDs...)
		}
	}
	if apache != "" && !notice {
		e.add(RuleMissingNotice, ClassLicense, e.cfg.License.MissingNotice, "", "Apache-2.0 text was detected and no NOTICE file was observed; that is only a problem if the author ships one elsewhere", apache)
	}
}

func conflictScope(r *evidence.Report, c evidence.Comparison) string {
	var parts []string
	for _, claim := range r.Claims {
		if slices.Contains(c.ClaimIDs, claim.ID) {
			parts = append(parts, claim.Source.ID+":"+string(claim.Predicate)+":"+string(claim.Scope.Kind)+":"+claim.Scope.Path)
		}
	}
	slices.Sort(parts)
	return strings.Join(parts, "|")
}

func (e *evaluator) lifecycle() {
	for _, c := range e.report.Claims {
		scope := "observed through " + c.Scope.ControllingVersion
		switch {
		case c.Predicate == evidence.PredicateRetraction && c.Value.Status == "retracted":
			e.add(RuleRetracted, ClassLifecycle, e.cfg.Lifecycle.Retracted, "", scope+": version is retracted. "+c.Value.Rationale, c.ID)
		case c.Predicate == evidence.PredicateDeprecation && c.Value.Status == "deprecated":
			e.add(RuleDeprecated, ClassLifecycle, e.cfg.Lifecycle.Deprecated, "", scope+": module is deprecated. "+c.Value.Rationale, c.ID)
		}
	}
}

func applyBaseline(findings, known []evidence.Finding) {
	ids := make(map[string]bool)
	for _, f := range known {
		ids[f.ID] = true
	}
	for i := range findings {
		if ids[findings[i].ID] && !isHard(findings[i].Rule) {
			findings[i].State = evidence.FindingBaselined
		}
	}
}

func applyExceptions(res *evidence.PolicyResult, findings []evidence.Finding, list []config.Exception, now time.Time) {
	for _, x := range list {
		name := describe(x)
		if x.Expired(now) {
			res.ExpiredExceptions = append(res.ExpiredExceptions, name)
			continue
		}
		if !x.Started(now) {
			res.UnusedExceptions = append(res.UnusedExceptions, name+", starts "+x.Created)
			continue
		}
		used := false
		for i := range findings {
			f := &findings[i]
			if f.State != evidence.FindingOpen || isHard(f.Rule) || !matches(x, *f) {
				continue
			}
			used = true
			f.State = evidence.FindingExcepted
			f.Exception = fmt.Sprintf("%s (owner %s, expires %s)", x.Reason, x.Owner, x.Expires)
		}
		if !used {
			res.UnusedExceptions = append(res.UnusedExceptions, name)
		}
	}
}

func describe(x config.Exception) string {
	if x.Finding != "" {
		return x.Finding + " expires " + x.Expires
	}
	return strings.TrimSpace(x.Match.Rule+" "+x.Match.Module+" "+x.Match.Version) + " expires " + x.Expires
}

func matches(x config.Exception, f evidence.Finding) bool {
	if x.Finding != "" {
		return x.Finding == f.ID
	}
	path, version, _ := strings.Cut(f.Module, "@")
	return x.Match.Rule == f.Rule && x.Match.Module == path &&
		(x.Match.Version == "" || x.Match.Version == version) && (x.Match.Scope == "" || x.Match.Scope == f.Scope)
}
