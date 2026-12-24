package report

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/license"
)

const labelWidth = 13

type Table struct {
	w     io.Writer
	color bool
	err   error
}

func NewTable(w io.Writer, color bool) *Table {
	return &Table{w: w, color: color}
}

func (t *Table) Err() error { return t.err }

func (t *Table) Row(label, format string, args ...any) {
	if t.err != nil {
		return
	}
	for i := range args {
		if s, ok := args[i].(string); ok {
			args[i] = Safe(s)
		}
	}
	padded := fmt.Sprintf("%-*s", labelWidth, label)
	if t.color && label != "" {
		padded = "\x1b[1m" + padded + "\x1b[0m"
	}
	_, t.err = fmt.Fprintf(t.w, "%s%s\n", padded, fmt.Sprintf(format, args...))
}

func (t *Table) Blank() {
	if t.err == nil {
		_, t.err = fmt.Fprintln(t.w)
	}
}

var statusText = map[evidence.Status]string{
	evidence.StatusMatch:                "matches",
	evidence.StatusMismatch:             "DOES NOT MATCH",
	evidence.StatusNoBaseline:           "no entry",
	evidence.StatusUnavailable:          "unavailable",
	evidence.StatusExcludedByPolicy:     "excluded by policy",
	evidence.StatusNotChecked:           "not checked",
	evidence.StatusAuthenticationFailed: "AUTHENTICATION FAILED",
}

func words(status string) string {
	if s := statusText[evidence.Status(status)]; s != "" {
		return s
	}
	return status
}

func (t *Table) Module(r *evidence.Report, digest string) {
	t.Row("MODULE", "%s", r.Module.String())
	if s := r.Selection; s != nil && s.Replacement != evidence.ReplacementNone {
		t.Row("REPLACES", "%s (requested by the build list)", strings.TrimSuffix(s.RequestedPath+"@"+s.RequestedVersion, "@"))
	}
	t.Row("STATUS", "%s", completion(r))
	a := r.Assurance
	t.Row("ZIP", "structure %s; checksum log: %s; go.sum: %s", words(a.ZipStructure), words(a.ZipVsSumDB), words(a.ZipVsBaseline))
	t.Row("MOD", "checksum log: %s; go.sum: %s", words(a.ModVsSumDB), words(a.ModVsBaseline))
	for _, v := range r.Verifications {
		t.check(v)
	}
	t.licenses(r)
	t.claims(r)
	t.comparisons(r)
	t.lifecycle(r)
	t.Row("OFFLINE", "%s", offline(r))
	for _, d := range r.Diagnostics {
		t.Row("NOTE", "%s: %s", d.Code, d.Message)
	}
	if len(r.Limitations) > 0 {
		t.Row("LIMITS", "%s", strings.Join(r.Limitations, ", "))
	}
	if digest != "" {
		t.Row("REPORT", "%s", digest)
	}
}

func completion(r *evidence.Report) string {
	switch r.Run.Completion {
	case evidence.Rejected:
		return "REJECTED, an integrity check failed: " + strings.Join(r.IntegrityProblems(), ", ")
	case evidence.Incomplete:
		return "incomplete: " + strings.Join(r.Run.IncompleteCause, ", ")
	}
	return "complete"
}

func (t *Table) check(v evidence.Verification) {
	name := strings.ReplaceAll(string(v.Check), "_", " ")
	switch v.Status {
	case evidence.StatusMismatch:
		t.Row("", "%s: expected %s, found %s", name, orDash(v.Expected), orDash(v.Actual))
		if v.Reason != "" {
			t.Row("", "  %s", v.Reason)
		}
	case evidence.StatusInvalid, evidence.StatusAuthenticationFailed, evidence.StatusUnavailable, evidence.StatusSynthesized, evidence.StatusExcludedByPolicy:
		t.Row("", "%s: %s", name, v.Reason)
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func headerFiles(v evidence.ClaimValue) string {
	n := len(v.Files)
	if v.Count != nil {
		n = *v.Count
	}
	if n == 1 {
		return "1 source file declares"
	}
	return fmt.Sprintf("%d source files declare", n)
}

func (t *Table) licenses(r *evidence.Report) {
	if r.Run.Completion == evidence.Rejected {
		t.Row("LICENSE", "withheld because an integrity check failed")
		return
	}
	shown := false
	label := func(name string) string {
		if shown {
			return ""
		}
		shown = true
		return name
	}
	for _, c := range r.Claims {
		switch c.Predicate {
		case evidence.PredicateLicenseDetected:
			t.Row(label("LICENSE"), "%s: %s", c.Scope.Path, detection(c.Value))
		case evidence.PredicateLicenseDeclared:
			if c.Scope.Kind == evidence.ScopeArchiveFile {
				t.Row(label("LICENSE"), "%s: %s (declared, file scope)", c.Scope.Path, expression(c.Value))
			}
		}
	}
	for _, c := range r.Claims {
		if c.Predicate == evidence.PredicateLicenseDeclared && c.Scope.Kind == evidence.ScopeArchiveFileSet {
			t.Row(label("LICENSE"), "%s %s", headerFiles(c.Value), expression(c.Value))
		}
	}
	if !shown {
		t.Row("LICENSE", "%s", noLicense(r))
	}
	for _, c := range r.Claims {
		if c.Predicate == evidence.PredicateFilePresent && c.Value.Role != string(license.RoleLicense) {
			t.Row(strings.ToUpper(c.Value.Role), "%s: present (digest recorded)", c.Scope.Path)
		}
	}
}

func noLicense(r *evidence.Report) string {
	if r.Assurance.LicenseEvidence == "missing" {
		return "no licence file found; this says nothing about which terms apply"
	}
	return "licence evidence is " + r.Assurance.LicenseEvidence
}

func detection(v evidence.ClaimValue) string {
	ids := strings.Join(slices.Concat(v.SPDXCandidates, v.OtherIDs), ", ")
	if ids == "" {
		return "text not identified"
	}
	return ids + " (" + v.Determination + ", file scope)"
}

func expression(v evidence.ClaimValue) string {
	if v.Expression != "" {
		return v.Expression
	}
	if v.RawText != "" {
		return "invalid expression " + v.RawText
	}
	return "an unreadable expression"
}

func (t *Table) claims(r *evidence.Report) {
	counts := map[string]int{}
	for _, c := range r.Claims {
		switch c.Predicate {
		case evidence.PredicateLicenseDetected:
			counts["detected"]++
		case evidence.PredicateLicenseDeclared:
			counts["declared"]++
		case evidence.PredicateLicenseAsserted:
			counts["asserted by other sources"]++
		}
	}
	parts := []string{}
	for _, k := range []string{"detected", "declared", "asserted by other sources"} {
		if counts[k] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
		}
	}
	summary := "no licence claims"
	if len(parts) > 0 {
		summary = "licence claims: " + strings.Join(parts, ", ")
	}
	t.Row("CLAIMS", "%d recorded; %s", len(r.Claims), summary)
}

func (t *Table) comparisons(r *evidence.Report) {
	label := "COMPARISON"
	for _, c := range r.Comparisons {
		suffix := ""
		if c.SharedLineage {
			suffix = " [both use the same detector]"
		}
		t.Row(label, "%s: %s; %s%s", c.Topic, strings.ReplaceAll(string(c.Status), "_", " "), c.Rationale, suffix)
		label = ""
	}
}

func (t *Table) lifecycle(r *evidence.Report) {
	for _, c := range r.Claims {
		if c.Predicate != evidence.PredicateRetraction && c.Predicate != evidence.PredicateDeprecation {
			continue
		}
		name := "retraction"
		if c.Predicate == evidence.PredicateDeprecation {
			name = "deprecation"
		}
		note := ""
		if c.Value.Rationale != "" {
			note = ": " + c.Value.Rationale
		}
		t.Row("LIFECYCLE", "%s: %s as seen in %s on %s%s", name, strings.ReplaceAll(c.Value.Status, "_", " "), c.Scope.ControllingVersion, observed(r, c.ID), note)
	}
}

func observed(r *evidence.Report, claim string) string {
	for _, o := range r.Observations {
		if o.ClaimID == claim {
			return o.ObservedAt.Format("2006-01-02")
		}
	}
	return "an unknown date"
}

func offline(r *evidence.Report) string {
	zip, mod, proof := false, false, false
	for _, a := range r.Artifacts {
		stored := a.Disposition == evidence.DispositionStored
		zip = zip || stored && a.Kind == evidence.ArtifactZip
		mod = mod || stored && a.Kind == evidence.ArtifactMod
		proof = proof || stored && a.Kind == evidence.ArtifactSumDBProof
	}
	switch {
	case zip && mod && proof:
		return "L2 with a full bundle; checksum log proof included (experimental)"
	case zip && mod:
		return "L2 with a full bundle; L3 not included"
	}
	return "L0 only; replay inputs are missing"
}

func (t *Table) Policy(p *evidence.PolicyResult) {
	outcome := map[evidence.PolicyOutcome]string{
		evidence.PolicyPass: "passed", evidence.PolicyReview: "review required", evidence.PolicyFail: "FAILED",
	}[p.Outcome]
	t.Row("POLICY", "%s (%s)", outcome, p.PolicyName)
	for _, f := range p.Findings {
		state := f.Action
		if f.State != evidence.FindingOpen {
			state = string(f.State)
		}
		t.Row("", "[%s] %s %s: %s", state, f.Module, f.Rule, f.Message)
		if f.State == evidence.FindingOpen && f.Action != "report" {
			t.Row("", "  finding %s", f.ID)
		}
	}
	for _, x := range p.ExpiredExceptions {
		t.Row("", "exception no longer applies: %s", x)
	}
	for _, x := range p.UnusedExceptions {
		t.Row("", "exception matched nothing: %s", x)
	}
}

func (t *Table) Verification(v *evidence.BundleVerification) {
	result := "passed"
	if !v.Passed {
		result = "FAILED"
	}
	t.Row("BUNDLE", "%s", result)
	t.Row("MANIFEST", "%s (%s)", v.ManifestDigest, strings.ReplaceAll(v.ManifestPin, "_", " "))
	t.Row("PROFILE", "%s; %d embedded files checked", string(v.Profile), v.BlobsVerified)
	note := ""
	if v.AchievedLevel == evidence.L3 {
		note = " (the log proof check is experimental)"
	}
	t.Row("LEVEL", "%s achieved%s, %s offered", string(v.AchievedLevel), note, string(v.OfferedLevel))
	for _, r := range v.Reports {
		t.Row("MODULE", "%s: replay %s, %d of %d claims reproduced, log proof %s", r.Module, strings.ReplaceAll(string(r.Replay), "_", " "),
			r.ClaimsReproduced, r.ClaimsRecorded, strings.ReplaceAll(string(r.LogProof), "_", " "))
		for _, p := range r.Problems {
			t.Row("", "%s", p)
		}
	}
	for _, p := range v.Problems {
		t.Row("PROBLEM", "%s", p)
	}
	if len(v.Limitations) > 0 {
		t.Row("LIMITS", "%s", strings.Join(v.Limitations, ", "))
	}
}

func (t *Table) Diff(d *evidence.Diff) {
	t.Row("BEFORE", "%s", d.Before)
	t.Row("AFTER", "%s", d.After)
	t.Row("SUMMARY", "%d added, %d removed, %d changed, %d unchanged", d.Summary.Added, d.Summary.Removed, d.Summary.Changed, d.Unchanged)
	for _, m := range d.Added {
		t.Row("ADDED", "%s", m)
	}
	for _, m := range d.Removed {
		t.Row("REMOVED", "%s", m)
	}
	for _, m := range d.Changed {
		if m.VersionChanged {
			t.Row("CHANGED", "%s %s -> %s", m.Path, m.BeforeVersion, m.AfterVersion)
		} else {
			t.Row("CHANGED", "%s@%s", m.Path, m.AfterVersion)
		}
		for _, c := range m.Substantive {
			scope := c.Scope.Path
			if scope == "" {
				scope = string(c.Scope.Kind)
			}
			t.Row("", "%s [%s, %s]: %s -> %s", string(c.Predicate), scope, c.Source, values(c.Before), values(c.After))
		}
		for _, c := range m.Assurance {
			t.Row("", "assurance %s: %s -> %s", c.Field, orDash(c.Before), orDash(c.After))
		}
		for _, s := range m.NewUnresolved {
			t.Row("", "newly unresolved: %s", s)
		}
		for _, s := range m.Resolved {
			t.Row("", "no longer reported: %s", s)
		}
		for _, c := range m.Observational {
			t.Row("", "observation only, %s: %s -> %s", c.Field, orDash(c.Before), orDash(c.After))
		}
	}
	for _, c := range d.PolicyChanges {
		t.Row("SETTINGS", "%s: %s -> %s", c.Field, orDash(c.Before), orDash(c.After))
	}
}

func values(list []evidence.ClaimValue) string {
	if len(list) == 0 {
		return "none"
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		out = append(out, short(v))
	}
	return strings.Join(out, " | ")
}

func short(v evidence.ClaimValue) string {
	switch {
	case v.GoH1 != "":
		return v.GoH1
	case v.Determination != "":
		return detection(v)
	case v.Expression != "":
		return v.Expression
	case v.Repository != "":
		return strings.TrimSpace(v.Repository + " " + v.RefName + " " + v.Revision)
	case len(v.Files) > 0:
		return v.Files[0].Digest
	case v.Count != nil:
		return fmt.Sprintf("%s, %d candidates", v.Status, *v.Count)
	case v.Status != "":
		return strings.TrimSpace(v.Status + " " + strings.Join(slices.Concat(v.SPDXCandidates, v.OtherIDs), ", "))
	}
	return "recorded"
}

func (t *Table) Inventory(inv *evidence.Inventory) {
	collectable, replaced, skipped := 0, 0, 0
	for _, m := range inv.Modules {
		if m.Collectable {
			collectable++
		} else if !m.Main {
			skipped++
		}
		if m.Replacement != evidence.ReplacementNone {
			replaced++
		}
	}
	t.Row("SCOPE", "%s", inv.Scope)
	t.Row("MODULES", "%d listed, %d can be collected, %d replaced, %d cannot be collected", len(inv.Modules), collectable, replaced, skipped)
	if inv.BaselineDigest != "" {
		t.Row("GO.SUM", "%d versions in go.sum are not in the selected build list", inv.UnusedPins)
	}
	for _, m := range inv.Modules {
		if !m.Collectable && !m.Main {
			t.Row("SKIPPED", "%s: %s", strings.TrimSuffix(m.RequestedPath+"@"+m.RequestedVersion, "@"), m.Reason)
		}
	}
	t.Row("LIMITS", "%s", strings.Join(inv.Limitations, ", "))
}

func (t *Table) Batch(reports []*evidence.Report, attempts []evidence.Attempt) {
	byName := make(map[string]*evidence.Report)
	for _, r := range reports {
		byName[r.Module.String()] = r
	}
	for _, a := range attempts {
		name := strings.TrimSuffix(a.Path+"@"+a.Version, "@")
		note := a.Reason
		if r := byName[name]; r != nil && note == "" {
			note = fmt.Sprintf("log %s, licence evidence %s", words(r.Assurance.ZipVsSumDB), r.Assurance.LicenseEvidence)
		}
		t.Row(strings.ToUpper(string(a.Status)), "%s: %s", name, note)
	}
}
