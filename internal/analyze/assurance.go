package analyze

import (
	"strings"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/claims"
	"github.com/naman9271/Module-Evidence/internal/license"
)

func Assess(r *evidence.Report, zip evidence.Status) evidence.Assurance {
	status := make(map[evidence.Check]evidence.Status)
	for _, v := range r.Verifications {
		if _, seen := status[v.Check]; !seen {
			status[v.Check] = v.Status
		}
	}
	a := evidence.Assurance{
		ZipStructure:  string(zip),
		ZipVsBaseline: string(status[evidence.CheckGoSumZip]),
		ModVsBaseline: string(status[evidence.CheckGoSumMod]),
		ZipVsSumDB:    string(status[evidence.CheckSumDBZip]),
		ModVsSumDB:    string(status[evidence.CheckSumDBMod]),
		SourceOrigin:  origin(r),
		Bytes:         bytesPresent(r, zip),
	}
	a.LicenseEvidence = licenseEvidence(r, zip)
	return a
}

func bytesPresent(r *evidence.Report, zip evidence.Status) string {
	present := 0
	for _, a := range r.Artifacts {
		if a.Kind == evidence.ArtifactZip || a.Kind == evidence.ArtifactMod {
			present++
		}
	}
	switch {
	case zip == evidence.StatusInvalid:
		return "corrupt"
	case present == 2:
		return "present"
	case present == 1:
		return "partial"
	}
	return "missing"
}

func origin(r *evidence.Report) string {
	for _, c := range r.Comparisons {
		if c.Topic == claims.TopicOrigin && c.Status == evidence.Disagreement {
			return "conflict"
		}
	}
	for _, c := range r.Claims {
		if c.Predicate == evidence.PredicateOrigin {
			return "claimed"
		}
	}
	return "unknown"
}

func licenseEvidence(r *evidence.Report, zip evidence.Status) string {
	if zip != evidence.StatusValid || r.Run.Completion == evidence.Rejected {
		return "incomplete"
	}
	for _, l := range r.Limitations {
		if l == "license_candidates_truncated" || l == "license_declarations_truncated" || l == "license_file_oversized" {
			return "incomplete"
		}
	}
	roles := make(map[string]string)
	for _, c := range r.Claims {
		if c.Predicate == evidence.PredicateFilePresent {
			roles[c.Scope.Path] = c.Value.Role
		}
	}
	root := make(map[string]bool)
	nested, unclear := false, false
	for _, c := range r.Claims {
		if c.Predicate != evidence.PredicateLicenseDetected || roles[c.Scope.Path] != string(license.RoleLicense) {
			continue
		}
		if strings.Contains(c.Scope.Path, "/") {
			nested = true
			continue
		}
		if c.Value.Determination != string(license.Detected) {
			unclear = true
		}
		for _, id := range c.Value.SPDXCandidates {
			root[id] = true
		}
	}
	switch {
	case unclear || len(root) > 1 || len(root) == 0 && nested:
		return "ambiguous"
	case len(root) == 1:
		return "detected"
	}
	return "missing"
}
