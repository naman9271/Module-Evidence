package evidence

import "time"

const (
	KindCorpus          = "corpus"
	KindSidecar         = "bom_sidecar"
	KindDiff            = "evidence_diff"
	KindPolicyResult    = "policy_result"
	KindDatasetRecord   = "dataset_record"
	KindDatasetClaim    = "dataset_claim"
	KindDatasetManifest = "dataset_manifest"
	KindCorrection      = "correction"
	KindVerification    = "bundle_verification"
)

type PolicyOutcome string

const (
	PolicyPass   PolicyOutcome = "pass"
	PolicyReview PolicyOutcome = "review"
	PolicyFail   PolicyOutcome = "fail"
)

type FindingState string

const (
	FindingOpen      FindingState = "open"
	FindingBaselined FindingState = "baselined"
	FindingExcepted  FindingState = "excepted"
)

type Finding struct {
	ID        string       `json:"id"`
	Rule      string       `json:"rule"`
	Class     string       `json:"class"`
	Action    string       `json:"action"`
	Module    string       `json:"module"`
	Scope     string       `json:"scope,omitempty"`
	Message   string       `json:"message"`
	ClaimIDs  []string     `json:"claim_ids"`
	State     FindingState `json:"state"`
	Exception string       `json:"exception,omitempty"`
}

type PolicyResult struct {
	SchemaVersion     string        `json:"schema_version"`
	Kind              string        `json:"kind"`
	ToolVersion       string        `json:"tool_version"`
	PolicyName        string        `json:"policy_name"`
	PolicyDigest      string        `json:"policy_digest"`
	EvaluatedAt       time.Time     `json:"evaluated_at"`
	EvidenceDigest    string        `json:"evidence_digest"`
	BaselineDigest    string        `json:"baseline_digest,omitempty"`
	Outcome           PolicyOutcome `json:"outcome"`
	IntegrityFailure  bool          `json:"integrity_failure"`
	Incomplete        bool          `json:"incomplete"`
	Findings          []Finding     `json:"findings"`
	ExpiredExceptions []string      `json:"expired_exceptions"`
	UnusedExceptions  []string      `json:"unused_exceptions"`
}

type FieldChange struct {
	Field  string `json:"field"`
	Before string `json:"before"`
	After  string `json:"after"`
}

type ClaimChange struct {
	Predicate Predicate    `json:"predicate"`
	Scope     Scope        `json:"scope"`
	Source    string       `json:"source"`
	Before    []ClaimValue `json:"before,omitempty"`
	After     []ClaimValue `json:"after,omitempty"`
}

type ModuleDiff struct {
	Path           string        `json:"path"`
	BeforeVersion  string        `json:"before_version"`
	AfterVersion   string        `json:"after_version"`
	VersionChanged bool          `json:"version_changed"`
	Substantive    []ClaimChange `json:"substantive"`
	Assurance      []FieldChange `json:"assurance"`
	NewUnresolved  []string      `json:"new_unresolved"`
	Resolved       []string      `json:"resolved"`
	Observational  []FieldChange `json:"observational"`
}

type DiffSummary struct {
	Substantive bool `json:"substantive"`
	Added       int  `json:"added"`
	Removed     int  `json:"removed"`
	Changed     int  `json:"changed"`
}

type Diff struct {
	SchemaVersion string        `json:"schema_version"`
	Kind          string        `json:"kind"`
	ToolVersion   string        `json:"tool_version"`
	Before        string        `json:"before"`
	After         string        `json:"after"`
	Added         []string      `json:"added"`
	Removed       []string      `json:"removed"`
	Changed       []ModuleDiff  `json:"changed"`
	PolicyChanges []FieldChange `json:"policy_changes"`
	Unchanged     int           `json:"unchanged"`
	Summary       DiffSummary   `json:"summary"`
}

type SidecarBOM struct {
	Digest       string `json:"digest"`
	Format       string `json:"format"`
	SpecVersion  string `json:"spec_version"`
	SerialNumber string `json:"serial_number,omitempty"`
}

type SidecarComponent struct {
	Reference        string       `json:"reference"`
	PURL             string       `json:"purl,omitempty"`
	MatchBasis       string       `json:"match_basis"`
	Module           Module       `json:"module"`
	ReportDigest     string       `json:"report_digest"`
	SemanticDigest   string       `json:"semantic_digest"`
	Completion       Completion   `json:"completion"`
	Assurance        Assurance    `json:"assurance"`
	Claims           []Claim      `json:"claims"`
	Comparisons      []Comparison `json:"comparisons"`
	DeclaredLicenses []string     `json:"declared_licenses,omitempty"`
	FieldConflicts   []string     `json:"field_conflicts,omitempty"`
	Limitations      []string     `json:"limitations"`
}

type UnmatchedComponent struct {
	Reference string `json:"reference"`
	PURL      string `json:"purl,omitempty"`
	Reason    string `json:"reason"`
}

type Sidecar struct {
	SchemaVersion       string               `json:"schema_version"`
	Kind                string               `json:"kind"`
	ToolVersion         string               `json:"tool_version"`
	BOM                 SidecarBOM           `json:"bom"`
	Components          []SidecarComponent   `json:"components"`
	UnmatchedComponents []UnmatchedComponent `json:"unmatched_components"`
	UnmatchedReports    []string             `json:"unmatched_reports"`
}

type CorpusModule struct {
	Path      string `json:"path"`
	Version   string `json:"version"`
	Stratum   string `json:"stratum"`
	Rationale string `json:"rationale,omitempty"`
}

type Corpus struct {
	SchemaVersion   string         `json:"schema_version"`
	Kind            string         `json:"kind"`
	Name            string         `json:"name"`
	Version         string         `json:"version"`
	SelectionMethod string         `json:"selection_method"`
	Modules         []CorpusModule `json:"modules"`
}

type DatasetArtifact struct {
	Kind      ArtifactKind `json:"kind"`
	SHA256    string       `json:"sha256"`
	SizeBytes int64        `json:"size_bytes"`
	GoH1      string       `json:"go_h1,omitempty"`
}

type DatasetSource struct {
	ID          string     `json:"id"`
	Kind        SourceKind `json:"kind"`
	ObservedAt  time.Time  `json:"observed_at"`
	Attribution string     `json:"attribution"`
}

type DatasetDetector struct {
	ID              string `json:"id"`
	Version         string `json:"version"`
	ConfigDigest    string `json:"config_digest"`
	SPDXListVersion string `json:"spdx_list_version"`
}

type DatasetRecord struct {
	SchemaVersion  string            `json:"schema_version"`
	Kind           string            `json:"kind"`
	Module         Module            `json:"module"`
	Stratum        string            `json:"stratum"`
	Status         Completion        `json:"status"`
	Reason         string            `json:"reason,omitempty"`
	ObservedAt     *time.Time        `json:"observed_at,omitempty"`
	Artifacts      []DatasetArtifact `json:"artifacts"`
	ClaimIDs       []string          `json:"claim_ids"`
	SemanticDigest string            `json:"semantic_digest,omitempty"`
	Sources        []DatasetSource   `json:"sources"`
	Detector       *DatasetDetector  `json:"detector,omitempty"`
	Assurance      *Assurance        `json:"assurance,omitempty"`
	Comparisons    []Comparison      `json:"comparisons"`
	Limitations    []string          `json:"limitations"`
}

type DatasetModuleKey struct {
	Path    string `json:"path"`
	Version string `json:"version"`
}

type DatasetClaim struct {
	SchemaVersion string           `json:"schema_version"`
	Kind          string           `json:"kind"`
	Module        DatasetModuleKey `json:"module"`
	Claim         Claim            `json:"claim"`
	Redacted      []string         `json:"redacted_fields,omitempty"`
}

type DatasetCounts struct {
	Attempted   int `json:"attempted"`
	Complete    int `json:"complete"`
	Incomplete  int `json:"incomplete"`
	Rejected    int `json:"rejected"`
	Claims      int `json:"claims"`
	Comparisons int `json:"comparisons"`
}

type DatasetQuality struct {
	CoverageNumerator            int `json:"coverage_numerator"`
	CoverageDenominator          int `json:"coverage_denominator"`
	ComparablePairs              int `json:"comparable_pairs"`
	SameScopeDisagreements       int `json:"same_scope_disagreements"`
	ScopeDifferences             int `json:"scope_differences"`
	InsufficientEvidence         int `json:"insufficient_evidence"`
	SourcesUnavailable           int `json:"sources_unavailable"`
	ClaimsWithResolvableEvidence int `json:"claims_with_resolvable_evidence"`
}

type DatasetFile struct {
	Name      string `json:"name"`
	Digest    string `json:"digest"`
	SizeBytes int64  `json:"size_bytes"`
	Records   int    `json:"records,omitempty"`
}

type DatasetManifest struct {
	SchemaVersion   string         `json:"schema_version"`
	Kind            string         `json:"kind"`
	Name            string         `json:"name"`
	Version         string         `json:"version"`
	ToolVersion     string         `json:"tool_version"`
	CorpusDigest    string         `json:"corpus_digest"`
	CaptureDigest   string         `json:"capture_digest"`
	CapturedFrom    time.Time      `json:"captured_from"`
	CapturedTo      time.Time      `json:"captured_to"`
	SelectionMethod string         `json:"selection_method"`
	License         string         `json:"license"`
	Attribution     []string       `json:"attribution"`
	Counts          DatasetCounts  `json:"counts"`
	Quality         DatasetQuality `json:"quality"`
	Files           []DatasetFile  `json:"files"`
}

type Correction struct {
	SchemaVersion string           `json:"schema_version"`
	Kind          string           `json:"kind"`
	ID            string           `json:"id"`
	Date          string           `json:"date"`
	Action        string           `json:"action"`
	ClaimID       string           `json:"claim_id"`
	SupersededBy  string           `json:"superseded_by,omitempty"`
	Module        DatasetModuleKey `json:"module"`
	Explanation   string           `json:"explanation"`
}

type ReplayStatus string

const (
	ReplayReproduced  ReplayStatus = "reproduced"
	ReplayNotRun      ReplayStatus = "integrity_only"
	ReplayMissing     ReplayStatus = "missing_inputs"
	ReplayUnsupported ReplayStatus = "unsupported_version"
	ReplayMismatch    ReplayStatus = "mismatch"
)

type ProofStatus string

const (
	ProofNotIncluded ProofStatus = "not_included"
	ProofNotChecked  ProofStatus = "not_checked"
	ProofVerified    ProofStatus = "verified"
	ProofFailed      ProofStatus = "failed"
)

type ReportVerification struct {
	Module           string       `json:"module"`
	ReportDigest     string       `json:"report_digest"`
	Completion       Completion   `json:"completion"`
	Replay           ReplayStatus `json:"replay"`
	LogProof         ProofStatus  `json:"log_proof"`
	Checkpoint       *Checkpoint  `json:"checkpoint,omitempty"`
	ClaimsRecorded   int          `json:"claims_recorded"`
	ClaimsReproduced int          `json:"claims_reproduced"`
	Problems         []string     `json:"problems"`
}

type BundleVerification struct {
	SchemaVersion  string               `json:"schema_version"`
	Kind           string               `json:"kind"`
	ToolVersion    string               `json:"tool_version"`
	ManifestDigest string               `json:"manifest_digest"`
	ManifestPin    string               `json:"manifest_pin"`
	Profile        Profile              `json:"profile"`
	OfferedLevel   ReplayLevel          `json:"offered_level"`
	AchievedLevel  ReplayLevel          `json:"achieved_level"`
	Passed         bool                 `json:"passed"`
	BlobsVerified  int                  `json:"blobs_verified"`
	Reports        []ReportVerification `json:"reports"`
	Problems       []string             `json:"problems"`
	Limitations    []string             `json:"limitations"`
}
