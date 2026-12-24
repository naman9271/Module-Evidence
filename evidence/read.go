package evidence

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/schema"
)

const (
	schemaMajor = 0
	schemaMinor = 1
)

var (
	ErrUnsupportedSchema = errors.New("unsupported schema version")
	ErrInvalidDocument   = errors.New("invalid evidence document")
)

func CheckSchemaVersion(v string) error {
	parts := strings.Split(v, ".")
	nums := make([]int, 0, 3)
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || strconv.Itoa(n) != p {
			return fmt.Errorf("%w: %q is not MAJOR.MINOR.PATCH", ErrUnsupportedSchema, v)
		}
		nums = append(nums, n)
	}
	if len(nums) != 3 {
		return fmt.Errorf("%w: %q is not MAJOR.MINOR.PATCH", ErrUnsupportedSchema, v)
	}
	if nums[0] != schemaMajor {
		return fmt.Errorf("%w: document uses major version %d, this reader supports %d.x", ErrUnsupportedSchema, nums[0], schemaMajor)
	}
	if nums[1] > schemaMinor {
		return fmt.Errorf("%w: document uses %s, newer than %s; upgrade the tool so that no field is silently dropped", ErrUnsupportedSchema, v, SchemaVersion)
	}
	return nil
}

func decode(name, kind string, data []byte, out any) error {
	doc, err := jsonx.Parse(data, jsonx.DefaultLimits)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidDocument, err)
	}
	if doc.Kind != jsonx.Object {
		return fmt.Errorf("%w: top level is not an object", ErrInvalidDocument)
	}
	if got := doc.GetString("kind"); got != kind {
		return fmt.Errorf("%w: kind is %q, want %q", ErrInvalidDocument, got, kind)
	}
	if err := CheckSchemaVersion(doc.GetString("schema_version")); err != nil {
		return err
	}
	if err := schema.Validate(name, data); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidDocument, err)
	}
	if err := jsonx.DecodeStrict(data, jsonx.DefaultLimits, out); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidDocument, err)
	}
	return nil
}

func DecodeReport(data []byte) (*Report, error) {
	r := new(Report)
	if err := decode(schema.Report, KindModuleReport, data, r); err != nil {
		return nil, err
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return r, nil
}

func DecodeBundleManifest(data []byte) (*BundleManifest, error) {
	m := new(BundleManifest)
	if err := decode(schema.BundleManifest, KindBundleManifest, data, m); err != nil {
		return nil, err
	}
	return m, nil
}

func DecodeInventory(data []byte) (*Inventory, error) {
	inv := new(Inventory)
	if err := decode(schema.Inventory, KindInventory, data, inv); err != nil {
		return nil, err
	}
	for _, m := range inv.Modules {
		if !m.Collectable {
			continue
		}
		if _, err := identity.New(m.EffectivePath, m.EffectiveVersion); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidDocument, err)
		}
	}
	return inv, nil
}

func decodeAs[T any](name, kind string, data []byte) (*T, error) {
	doc := new(T)
	if err := decode(name, kind, data, doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func DecodeCorpus(data []byte) (*Corpus, error) {
	c, err := decodeAs[Corpus](schema.Corpus, KindCorpus, data)
	if err != nil {
		return nil, err
	}
	seen := make(map[identity.Ref]bool)
	for _, m := range c.Modules {
		ref, err := identity.New(m.Path, m.Version)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidDocument, err)
		}
		if seen[ref] {
			return nil, fmt.Errorf("%w: %s is listed twice", ErrInvalidDocument, ref)
		}
		seen[ref] = true
	}
	return c, nil
}

func DecodeSidecar(data []byte) (*Sidecar, error) {
	return decodeAs[Sidecar](schema.Sidecar, KindSidecar, data)
}

func DecodeDiff(data []byte) (*Diff, error) {
	return decodeAs[Diff](schema.Diff, KindDiff, data)
}

func DecodePolicyResult(data []byte) (*PolicyResult, error) {
	return decodeAs[PolicyResult](schema.PolicyResult, KindPolicyResult, data)
}

func DecodeBundleVerification(data []byte) (*BundleVerification, error) {
	return decodeAs[BundleVerification](schema.Verification, KindVerification, data)
}

func DecodeDatasetManifest(data []byte) (*DatasetManifest, error) {
	return decodeAs[DatasetManifest](schema.DatasetIndex, KindDatasetManifest, data)
}

func DecodeDatasetRecord(data []byte) (*DatasetRecord, error) {
	return decodeAs[DatasetRecord](schema.DatasetRecord, KindDatasetRecord, data)
}

func DecodeDatasetClaim(data []byte) (*DatasetClaim, error) {
	return decodeAs[DatasetClaim](schema.DatasetClaim, KindDatasetClaim, data)
}

func DecodeCorrection(data []byte) (*Correction, error) {
	return decodeAs[Correction](schema.Correction, KindCorrection, data)
}

func Encode(doc any) ([]byte, error) {
	return jsonx.MarshalIndent(doc)
}

func ValidDigest(s string) bool {
	enc, ok := strings.CutPrefix(s, "sha256:")
	if !ok || len(enc) != 64 || strings.ToLower(enc) != enc {
		return false
	}
	_, err := hex.DecodeString(enc)
	return err == nil
}

func ValidGoH1(s string) bool {
	enc, ok := strings.CutPrefix(s, "h1:")
	if !ok {
		return false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(enc)
	return err == nil && len(raw) == 32
}

type validator struct {
	report    *Report
	artifacts map[string]bool
	claims    map[string]bool
	acquired  map[string]bool
	hashes    map[string]string
	kinds     map[string][]ArtifactKind
}

func (r *Report) Validate() error {
	if err := CheckSchemaVersion(r.SchemaVersion); err != nil {
		return err
	}
	v := &validator{report: r, artifacts: map[string]bool{}, claims: map[string]bool{}, acquired: map[string]bool{}, hashes: map[string]string{}, kinds: map[string][]ArtifactKind{}}
	for _, check := range []func() error{v.identity, v.collectArtifacts, v.collectClaims, v.observations, v.comparisons, v.verifications, v.summary} {
		if err := check(); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidDocument, err)
		}
	}
	return nil
}

func (v *validator) identity() error {
	r := v.report
	if r.Kind != KindModuleReport {
		return fmt.Errorf("kind is %q", r.Kind)
	}
	if r.LicenseConclusion != NoAssertion {
		return fmt.Errorf("license_conclusion must be %s", NoAssertion)
	}
	ref, err := identity.New(r.Module.Path, r.Module.Version)
	if err != nil {
		return err
	}
	if r.Module.Ecosystem != identity.Ecosystem {
		return fmt.Errorf("unsupported ecosystem %q", r.Module.Ecosystem)
	}
	purl, err := ref.PURL()
	if err != nil {
		return err
	}
	if r.Module.PURL != "" && r.Module.PURL != purl {
		return fmt.Errorf("purl %q does not describe %s", r.Module.PURL, ref)
	}
	return nil
}

var repeatable = []ArtifactKind{ArtifactFile, ArtifactAssertions}

func (v *validator) collectArtifacts() error {
	count := make(map[ArtifactKind]int)
	for _, a := range v.report.Artifacts {
		if count[a.Kind]++; count[a.Kind] > 1 && !slices.Contains(repeatable, a.Kind) {
			return fmt.Errorf("more than one %s artifact", a.Kind)
		}
		v.kinds[a.ID] = append(v.kinds[a.ID], a.Kind)
		if !ValidDigest(a.ID) {
			return fmt.Errorf("artifact id %q is not a sha256 digest", a.ID)
		}
		if a.GoH1 != "" && !ValidGoH1(a.GoH1) {
			return fmt.Errorf("artifact %s has malformed go_h1", a.ID)
		}
		v.artifacts[a.ID] = true
		if a.GoH1 != "" {
			v.hashes[a.ID] = a.GoH1
		}
	}
	for _, a := range v.report.Acquisitions {
		if v.acquired[a.ID] {
			return fmt.Errorf("duplicate acquisition %s", a.ID)
		}
		v.acquired[a.ID] = true
		if a.ArtifactID != "" && !v.artifacts[a.ArtifactID] {
			return fmt.Errorf("acquisition %s references unknown artifact %s", a.ID, a.ArtifactID)
		}
	}
	return nil
}

func (v *validator) collectClaims() error {
	for _, c := range v.report.Claims {
		want, err := ClaimID(v.report.Module, c)
		if err != nil {
			return err
		}
		if c.ID != want {
			return fmt.Errorf("claim id %s does not match its content (%s)", c.ID, want)
		}
		if v.claims[c.ID] {
			return fmt.Errorf("duplicate claim %s", c.ID)
		}
		v.claims[c.ID] = true
		if c.Subject != v.report.Module.String() {
			return fmt.Errorf("claim %s has subject %q", c.ID, c.Subject)
		}
		for _, id := range c.Evidence {
			if !v.artifacts[id] {
				return fmt.Errorf("claim %s references unknown artifact %s", c.ID, id)
			}
		}
	}
	digest, err := SemanticDigest(v.report.Claims)
	if err != nil {
		return err
	}
	if digest != v.report.SemanticDigest {
		return fmt.Errorf("semantic_digest %s does not match the claims (%s)", v.report.SemanticDigest, digest)
	}
	return nil
}

func (v *validator) observations() error {
	seen := make(map[string]bool)
	for _, o := range v.report.Observations {
		if !v.claims[o.ClaimID] {
			return fmt.Errorf("observation references unknown claim %s", o.ClaimID)
		}
		if o.AcquisitionID != "" && !v.acquired[o.AcquisitionID] {
			return fmt.Errorf("observation references unknown acquisition %s", o.AcquisitionID)
		}
		seen[o.ClaimID] = true
	}
	if len(seen) != len(v.claims) {
		return errors.New("every claim needs at least one observation")
	}
	return nil
}

func (v *validator) comparisons() error {
	for _, c := range v.report.Comparisons {
		for _, id := range c.ClaimIDs {
			if !v.claims[id] {
				return fmt.Errorf("comparison %s references unknown claim %s", c.ID, id)
			}
		}
		want, err := ComparisonID(c)
		if err != nil {
			return err
		}
		if want != c.ID {
			return fmt.Errorf("comparison id %s does not match its content", c.ID)
		}
	}
	return nil
}

func (v Verification) FailsIntegrity() bool {
	switch v.Check {
	case CheckManifestInZip, CheckManifestModule:
		return false
	}
	switch v.Status {
	case StatusMismatch, StatusInvalid, StatusAuthenticationFailed:
		return true
	}
	return false
}

func (r *Report) IntegrityProblems() []string {
	var out []string
	for _, v := range r.Verifications {
		if v.FailsIntegrity() {
			out = append(out, string(v.Check)+"="+string(v.Status))
		}
	}
	return out
}

func (r *Report) checkStatus(check Check) string {
	for _, v := range r.Verifications {
		if v.Check == check {
			return string(v.Status)
		}
	}
	return ""
}

func (v *validator) summary() error {
	r, a := v.report, v.report.Assurance
	for _, field := range []struct {
		name, value string
		check       Check
	}{
		{"zip_structure", a.ZipStructure, CheckZipStructure},
		{"zip_vs_baseline", a.ZipVsBaseline, CheckGoSumZip},
		{"mod_vs_baseline", a.ModVsBaseline, CheckGoSumMod},
		{"zip_vs_sumdb", a.ZipVsSumDB, CheckSumDBZip},
		{"mod_vs_sumdb", a.ModVsSumDB, CheckSumDBMod},
	} {
		if got := r.checkStatus(field.check); got != field.value {
			return fmt.Errorf("assurance.%s is %q but the verification says %q", field.name, field.value, got)
		}
	}
	want := Complete
	switch {
	case len(r.IntegrityProblems()) > 0:
		want = Rejected
	case len(r.Run.IncompleteCause) > 0:
		want = Incomplete
	}
	if r.Run.Completion != want {
		return fmt.Errorf("run.completion is %q but the recorded checks and causes mean %q", r.Run.Completion, want)
	}
	return nil
}

var hashChecks = []Check{CheckGoSumZip, CheckGoSumMod, CheckSumDBZip, CheckSumDBMod, CheckSumDBProofZip, CheckSumDBProofMod}

func (v *validator) checkedContent(c Verification, first bool) error {
	if c.Actual == "" {
		return nil
	}
	kind := ArtifactZip
	if slices.Contains([]Check{CheckGoSumMod, CheckSumDBMod, CheckSumDBProofMod}, c.Check) {
		kind = ArtifactMod
	}
	kinds := v.kinds[c.ArtifactID]
	if !slices.Contains(kinds, kind) && (first || kind != ArtifactMod || !slices.Contains(kinds, ArtifactLatestMod)) {
		return fmt.Errorf("verification %s does not name the %s that it checked", c.Check, kind)
	}
	if h1 := v.hashes[c.ArtifactID]; c.Actual != h1 {
		return fmt.Errorf("verification %s compares %s but artifact %s has %q", c.Check, c.Actual, c.ArtifactID, h1)
	}
	return nil
}

func (v *validator) verifications() error {
	seen := make(map[Check]bool)
	for _, c := range v.report.Verifications {
		if c.ArtifactID != "" && !v.artifacts[c.ArtifactID] {
			return fmt.Errorf("verification %s references unknown artifact %s", c.Check, c.ArtifactID)
		}
		if !slices.Contains(hashChecks, c.Check) {
			continue
		}
		if err := v.checkedContent(c, !seen[c.Check]); err != nil {
			return err
		}
		seen[c.Check] = true
		equal := c.Expected != "" && c.Expected == c.Actual
		if c.Status == StatusMatch && !equal {
			return fmt.Errorf("verification %s claims a match but its values differ", c.Check)
		}
		if c.Status == StatusMismatch && equal {
			return fmt.Errorf("verification %s claims a mismatch but its values are equal", c.Check)
		}
	}
	return nil
}
