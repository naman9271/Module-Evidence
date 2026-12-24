package claims

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/acquire/depsdev"
	"github.com/naman9271/Module-Evidence/internal/license"
)

const (
	TopicLicense = "license"
	TopicOrigin  = "origin"

	reviewFile   = "open the named file from the exact module zip and compare it with the other source"
	reviewSource = "check which revision and files each source examined, then report a correction to the source that is wrong"
	reviewText   = "read the file; the detector could not account for enough of the text"
)

type comparer struct {
	out []evidence.Comparison
	err error
}

func Compare(list []evidence.Claim, unavailable []string) ([]evidence.Comparison, error) {
	c := new(comparer)
	var detected, declared, asserted, origins []evidence.Claim
	for _, claim := range evidence.SortClaims(slices.Clone(list)) {
		switch claim.Predicate {
		case evidence.PredicateLicenseDetected:
			detected = append(detected, claim)
		case evidence.PredicateLicenseDeclared:
			declared = append(declared, claim)
		case evidence.PredicateLicenseAsserted:
			asserted = append(asserted, claim)
		case evidence.PredicateOrigin:
			origins = append(origins, claim)
		}
	}
	scopes := make(map[evidence.Scope][]evidence.Claim)
	for _, claim := range slices.Concat(detected, declared, asserted) {
		if claim.Scope.Kind != evidence.ScopeArchiveFileSet {
			scopes[claim.Scope] = append(scopes[claim.Scope], claim)
		}
	}
	for _, list := range scopes {
		for i, a := range list {
			for _, b := range list[i+1:] {
				c.sameScope(a, b)
			}
		}
	}
	for _, a := range asserted {
		c.acrossScopes(a, detected, declared)
	}
	for i, a := range asserted {
		for _, b := range asserted[i+1:] {
			if a.Scope != b.Scope {
				c.scopeDifference([]evidence.Claim{a, b})
			}
		}
	}
	for i, a := range origins {
		for _, b := range origins[i+1:] {
			c.origins(a, b)
		}
	}
	for _, source := range unavailable {
		if len(detected) > 0 {
			c.add(TopicLicense, evidence.SourceUnavailable, detected, false,
				fmt.Sprintf("%s was requested but could not be read, so local evidence was not compared with it", source), "retry later; local evidence is unaffected")
		}
	}
	slices.SortFunc(c.out, func(a, b evidence.Comparison) int { return strings.Compare(a.ID, b.ID) })
	c.out = slices.CompactFunc(c.out, func(a, b evidence.Comparison) bool { return a.ID == b.ID })
	return c.out, c.err
}

func (c *comparer) add(topic string, status evidence.ComparisonStatus, list []evidence.Claim, shared bool, rationale, review string) {
	if c.err != nil {
		return
	}
	cmp := evidence.Comparison{
		Topic: topic, Status: status, ClaimIDs: evidence.ClaimIDs(list), Rationale: rationale, SharedLineage: shared, SuggestedReview: review,
	}
	cmp.ID, c.err = evidence.ComparisonID(cmp)
	c.out = append(c.out, cmp)
}

func usesLicensecheck(c evidence.Claim) bool {
	return c.Source.ID == license.DetectorID || c.Source.ID == depsdev.SourceID
}

func ids(c evidence.Claim) []string {
	out := slices.Concat(c.Value.SPDXCandidates, c.Value.OtherIDs)
	slices.Sort(out)
	return slices.Compact(out)
}

func decisive(c evidence.Claim) bool {
	if len(c.Value.SPDXCandidates) == 0 {
		return false
	}
	if c.Value.Determination != "" && c.Value.Determination != string(license.Detected) {
		return false
	}
	return c.Value.Valid == nil || *c.Value.Valid
}

func compound(c evidence.Claim) bool {
	return strings.Contains(c.Value.Expression, " ")
}

func name(c evidence.Claim) string {
	return fmt.Sprintf("%s (%s)", c.Source.ID, c.Predicate)
}

func describe(c evidence.Claim) string {
	if c.Value.Expression != "" {
		return c.Value.Expression
	}
	if list := ids(c); len(list) > 0 {
		return strings.Join(list, ", ")
	}
	return "no identifier"
}

func tagInMixedFile(a, b evidence.Claim) bool {
	if a.Predicate == evidence.PredicateLicenseDeclared {
		a, b = b, a
	}
	return a.Predicate == evidence.PredicateLicenseDetected && b.Predicate == evidence.PredicateLicenseDeclared && len(ids(a)) > 1
}

func (c *comparer) sameScope(a, b evidence.Claim) {
	pair := []evidence.Claim{a, b}
	shared := usesLicensecheck(a) && usesLicensecheck(b)
	where := string(a.Scope.Kind)
	if a.Scope.Path != "" {
		where += " " + a.Scope.Path
	}
	summary := fmt.Sprintf("%s reports %s; %s reports %s", name(a), describe(a), name(b), describe(b))
	switch {
	case !decisive(a) || !decisive(b):
		c.add(TopicLicense, evidence.InsufficientEvidence, pair, shared, fmt.Sprintf("%s: %s; at least one side is not a decisive identification", where, summary), reviewText)
	case !slices.Equal(ids(a), ids(b)) && tagInMixedFile(a, b):
		c.add(TopicLicense, evidence.NotComparable, pair, shared, fmt.Sprintf("%s: %s; the file holds several licence texts and the tag does not say which part it covers", where, summary), reviewFile)
	case !slices.Equal(ids(a), ids(b)):
		c.add(TopicLicense, evidence.Disagreement, pair, shared, fmt.Sprintf("%s: %s", where, summary), reviewSource)
	case a.Value.Expression == b.Value.Expression && a.Value.Expression != "":
		c.add(TopicLicense, evidence.Agreement, pair, shared, fmt.Sprintf("%s: both state %s", where, describe(a)), "")
	case compound(a) || compound(b) || len(ids(a)) > 1:
		c.add(TopicLicense, evidence.NotComparable, pair, shared, fmt.Sprintf("%s: %s; the identifiers are the same but a list does not say whether they combine with AND or OR", where, summary), reviewFile)
	default:
		c.add(TopicLicense, evidence.Agreement, pair, shared, fmt.Sprintf("%s: both report %s", where, describe(a)), "")
	}
}

func (c *comparer) acrossScopes(asserted evidence.Claim, detected, declared []evidence.Claim) {
	var others, headers []evidence.Claim
	var found, extra []string
	unidentified := 0
	for _, d := range detected {
		if d.Scope == asserted.Scope {
			continue
		}
		others = append(others, d)
		found = append(found, d.Value.SPDXCandidates...)
		if d.Value.Determination == string(license.Unidentified) {
			unidentified++
		}
	}
	for _, d := range declared {
		if d.Scope.Kind != evidence.ScopeArchiveFileSet {
			continue
		}
		unnamed := slices.DeleteFunc(slices.Clone(d.Value.SPDXCandidates), func(id string) bool {
			return slices.Contains(asserted.Value.SPDXCandidates, id)
		})
		if len(unnamed) > 0 {
			headers = append(headers, d)
			extra = append(extra, unnamed...)
		}
	}
	shared := usesLicensecheck(asserted)
	if len(others) == 0 {
		if len(detected) == 0 {
			c.add(TopicLicense, evidence.InsufficientEvidence, []evidence.Claim{asserted}, shared,
				fmt.Sprintf("%s reports %s but no licence text was classified in the module zip", name(asserted), describe(asserted)), reviewFile)
		}
		return
	}
	found, extra = sortedSet(found), sortedSet(extra)
	relation := "the identifier sets differ, which is not by itself a contradiction"
	if len(found) > 0 && slices.Equal(found, asserted.Value.SPDXCandidates) && len(asserted.Value.OtherIDs) == 0 {
		relation = "the identifier sets are the same, but the scopes are not"
	}
	if unidentified > 0 {
		relation += fmt.Sprintf("; the text of %s was not identified", files(unidentified))
	}
	if len(extra) > 0 {
		relation += fmt.Sprintf("; source file headers also declare %s, which %s does not name", strings.Join(extra, ", "), asserted.Source.ID)
	}
	c.add(TopicLicense, evidence.ScopeDifference, slices.Concat(others, headers, []evidence.Claim{asserted}), shared,
		fmt.Sprintf("%s speaks about %s (%s); the detector speaks about %s (%s); %s",
			name(asserted), asserted.Scope.Kind, describe(asserted), files(len(others)), orNone(found), relation), reviewFile)
}

func sortedSet(list []string) []string {
	slices.Sort(list)
	return slices.Compact(list)
}

func files(n int) string {
	if n == 1 {
		return "1 archive file"
	}
	return fmt.Sprintf("%d archive files", n)
}

func orNone(list []string) string {
	if len(list) == 0 {
		return "no identifier"
	}
	return strings.Join(list, ", ")
}

func (c *comparer) scopeDifference(pair []evidence.Claim) {
	a, b := pair[0], pair[1]
	c.add(TopicLicense, evidence.ScopeDifference, pair, usesLicensecheck(a) && usesLicensecheck(b),
		fmt.Sprintf("%s speaks about %s (%s); %s speaks about %s (%s)", name(a), a.Scope.Kind, describe(a), name(b), b.Scope.Kind, describe(b)),
		"compare the exact source revision before treating this as a conflict")
}

func (c *comparer) origins(a, b evidence.Claim) {
	x, y := repository(a.Value.Repository), repository(b.Value.Repository)
	pair := []evidence.Claim{a, b}
	switch {
	case x == "" || y == "":
		c.add(TopicOrigin, evidence.InsufficientEvidence, pair, false, "at least one source names no repository", "")
	case x == y:
		c.add(TopicOrigin, evidence.Agreement, pair, false, fmt.Sprintf("both name %s; both derive from what the module path resolved to, so this is not independent proof of origin", x), "")
	default:
		c.add(TopicOrigin, evidence.Disagreement, pair, false, fmt.Sprintf("%s names %s; %s names %s", a.Source.ID, x, b.Source.ID, y), "check whether the repository moved or was mirrored")
	}
}

func repository(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Host + strings.TrimSuffix(strings.TrimSuffix(u.Path, "/"), ".git"))
}
