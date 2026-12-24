package evidence

import (
	"encoding/json"
	"time"
)

const (
	SchemaVersion = "0.1.0"

	KindModuleReport   = "module_report"
	KindBundleManifest = "bundle_manifest"
	KindInventory      = "inventory"

	NoAssertion = "NOASSERTION"
)

type Module struct {
	Ecosystem string `json:"ecosystem"`
	Path      string `json:"path"`
	Version   string `json:"version"`
	PURL      string `json:"purl,omitempty"`
}

func (m Module) String() string { return m.Path + "@" + m.Version }

type Replacement string

const (
	ReplacementNone   Replacement = "none"
	ReplacementModule Replacement = "module"
	ReplacementLocal  Replacement = "local"
)

type Selection struct {
	RequestedPath    string      `json:"requested_path"`
	RequestedVersion string      `json:"requested_version,omitempty"`
	Replacement      Replacement `json:"replacement"`
	Scope            string      `json:"scope"`
	Indirect         bool        `json:"indirect,omitempty"`
	InventoryDigest  string      `json:"inventory_digest,omitempty"`
}

type Mode string

const (
	ModeOnline  Mode = "online"
	ModeOffline Mode = "offline"
)

type Completion string

const (
	Complete   Completion = "complete"
	Incomplete Completion = "incomplete"
	Rejected   Completion = "rejected"
)

type Detector struct {
	ID                    string `json:"id"`
	Version               string `json:"version"`
	CandidateRulesVersion string `json:"candidate_rules_version"`
	HeaderScanVersion     string `json:"header_scan_version"`
	SPDXListVersion       string `json:"spdx_list_version"`
	ConfigDigest          string `json:"config_digest"`
	MinCoverageBP         int    `json:"min_coverage_bp"`
	MaxFileBytes          int64  `json:"max_file_bytes"`
	MaxCandidates         int    `json:"max_candidates"`
	SourceHeaders         bool   `json:"source_headers"`
	MaxHeaderFiles        int    `json:"max_header_files"`
	HeaderBytes           int64  `json:"header_bytes"`
}

type Limits struct {
	MaxZipBytes          int64 `json:"max_zip_bytes"`
	MaxUncompressedBytes int64 `json:"max_uncompressed_bytes"`
	MaxZipEntries        int   `json:"max_zip_entries"`
	MaxMetadataBytes     int64 `json:"max_metadata_bytes"`
	MetadataTimeoutMS    int64 `json:"metadata_timeout_ms"`
	ArchiveTimeoutMS     int64 `json:"archive_timeout_ms"`
}

type Run struct {
	ID              string     `json:"id"`
	ToolVersion     string     `json:"tool_version"`
	GoVersion       string     `json:"go_version"`
	Mode            Mode       `json:"mode"`
	StartedAt       time.Time  `json:"started_at"`
	FinishedAt      time.Time  `json:"finished_at"`
	ConfigDigest    string     `json:"config_digest"`
	BaselineDigest  string     `json:"baseline_digest,omitempty"`
	Limits          Limits     `json:"limits"`
	Detector        Detector   `json:"detector"`
	Completion      Completion `json:"completion"`
	IncompleteCause []string   `json:"incomplete_causes,omitempty"`
}

type ArtifactKind string

const (
	ArtifactZip         ArtifactKind = "module_zip"
	ArtifactMod         ArtifactKind = "module_mod"
	ArtifactInfo        ArtifactKind = "module_info"
	ArtifactFile        ArtifactKind = "archive_file"
	ArtifactDepsDev     ArtifactKind = "deps_dev_response"
	ArtifactVersionList ArtifactKind = "proxy_version_list"
	ArtifactLatestMod   ArtifactKind = "controlling_module_mod"
	ArtifactAssertions  ArtifactKind = "assertion_document"
	ArtifactSumDBProof  ArtifactKind = "checksum_log_proof"
	ArtifactSumDBRecord ArtifactKind = "checksum_log_record"
)

type Disposition string

const (
	DispositionStored     Disposition = "stored"
	DispositionDigestOnly Disposition = "digest_only"
	DispositionRejected   Disposition = "rejected"
)

type Artifact struct {
	ID          string       `json:"id"`
	Kind        ArtifactKind `json:"kind"`
	SizeBytes   int64        `json:"size_bytes"`
	GoH1        string       `json:"go_h1,omitempty"`
	Disposition Disposition  `json:"disposition"`
	Path        string       `json:"path,omitempty"`
}

type SourceKind string

const (
	SourceModuleProxy  SourceKind = "module_proxy"
	SourceLocalFile    SourceKind = "local_file"
	SourceChecksumDB   SourceKind = "checksum_database"
	SourceDepsDev      SourceKind = "deps_dev"
	SourceArchive      SourceKind = "module_archive"
	SourceDetector     SourceKind = "detector"
	SourceDeclaration  SourceKind = "file_declaration"
	SourceUserDocument SourceKind = "assertion_document"
	SourceBOM          SourceKind = "bom"
)

type Acquisition struct {
	ID         string       `json:"id"`
	Kind       ArtifactKind `json:"kind"`
	ArtifactID string       `json:"artifact_id,omitempty"`
	Source     SourceKind   `json:"source"`
	Endpoint   string       `json:"endpoint,omitempty"`
	ObservedAt time.Time    `json:"observed_at"`
	Outcome    string       `json:"outcome"`
	HTTPStatus int          `json:"http_status,omitempty"`
	MediaType  string       `json:"media_type,omitempty"`
	Attempts   int          `json:"attempts,omitempty"`
	FromCache  bool         `json:"from_cache,omitempty"`
	Reason     string       `json:"reason,omitempty"`
}

type Check string

const (
	CheckZipStructure   Check = "zip_structure"
	CheckInfoVersion    Check = "info_version"
	CheckGoSumZip       Check = "gosum_zip_hash"
	CheckGoSumMod       Check = "gosum_mod_hash"
	CheckSumDBZip       Check = "sumdb_zip_hash"
	CheckSumDBMod       Check = "sumdb_mod_hash"
	CheckManifestInZip  Check = "zip_go_mod_consistency"
	CheckBaselineVsLog  Check = "baseline_log_agreement"
	CheckSumDBProofZip  Check = "sumdb_proof_zip_hash"
	CheckSumDBProofMod  Check = "sumdb_proof_mod_hash"
	CheckManifestModule Check = "mod_module_path"
)

type Status string

const (
	StatusMatch                Status = "match"
	StatusMismatch             Status = "mismatch"
	StatusValid                Status = "valid"
	StatusInvalid              Status = "invalid"
	StatusNoBaseline           Status = "no_baseline"
	StatusUnavailable          Status = "unavailable"
	StatusExcludedByPolicy     Status = "excluded_by_policy"
	StatusNotChecked           Status = "not_checked"
	StatusAuthenticationFailed Status = "authentication_failed"
	StatusSynthesized          Status = "synthesized"
	StatusAbsent               Status = "absent"
)

type Checkpoint struct {
	Log      string   `json:"log"`
	TreeSize int64    `json:"tree_size"`
	RootHash string   `json:"root_hash"`
	KeyIDs   []string `json:"verified_key_ids"`
}

type Verification struct {
	Check                Check       `json:"check"`
	ArtifactID           string      `json:"artifact_id,omitempty"`
	Status               Status      `json:"status"`
	Expected             string      `json:"expected,omitempty"`
	Actual               string      `json:"actual,omitempty"`
	TrustRootID          string      `json:"trust_root_id,omitempty"`
	Checkpoint           *Checkpoint `json:"checkpoint,omitempty"`
	OfflineProofIncluded bool        `json:"offline_proof_included"`
	Reason               string      `json:"reason,omitempty"`
}

type Predicate string

const (
	PredicateZipHash           Predicate = "integrity.zip_hash"
	PredicateModHash           Predicate = "integrity.mod_hash"
	PredicateFilePresent       Predicate = "file.present"
	PredicateLicenseDetected   Predicate = "license.detected"
	PredicateLicenseDeclared   Predicate = "license.declared"
	PredicateLicenseAsserted   Predicate = "license.asserted"
	PredicateLicenseSearch     Predicate = "license.search"
	PredicateOrigin            Predicate = "origin.claimed"
	PredicateRetraction        Predicate = "lifecycle.retraction"
	PredicateDeprecation       Predicate = "lifecycle.deprecation"
	PredicateManifestSynthetic Predicate = "manifest.synthesized"
)

type ScopeKind string

const (
	ScopeModuleVersion  ScopeKind = "module_version"
	ScopeDistribution   ScopeKind = "module_distribution"
	ScopeManifest       ScopeKind = "module_manifest"
	ScopeArchiveFile    ScopeKind = "archive_file"
	ScopeArchiveFileSet ScopeKind = "archive_file_set"
	ScopeSourceRevision ScopeKind = "source_revision"
	ScopeRepositoryHead ScopeKind = "repository_head"
	ScopeModuleLine     ScopeKind = "module_line"
)

type Scope struct {
	Kind               ScopeKind `json:"kind"`
	Path               string    `json:"path,omitempty"`
	Repository         string    `json:"repository,omitempty"`
	Revision           string    `json:"revision,omitempty"`
	ControllingVersion string    `json:"controlling_version,omitempty"`
}

type FileRef struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

type TextMatch struct {
	ID    string `json:"id"`
	Start int    `json:"start"`
	End   int    `json:"end"`
	URL   bool   `json:"url,omitempty"`
}

type ClaimValue struct {
	GoH1                      string      `json:"go_h1,omitempty"`
	Role                      string      `json:"role,omitempty"`
	MatchedRule               string      `json:"matched_rule,omitempty"`
	SizeBytes                 *int64      `json:"size_bytes,omitempty"`
	Determination             string      `json:"determination,omitempty"`
	SPDXCandidates            []string    `json:"spdx_candidates,omitempty"`
	OtherIDs                  []string    `json:"other_ids,omitempty"`
	CoverageBP                *int        `json:"coverage_bp,omitempty"`
	Matches                   []TextMatch `json:"matches,omitempty"`
	Expression                string      `json:"expression,omitempty"`
	RawText                   string      `json:"raw_text,omitempty"`
	Valid                     *bool       `json:"valid,omitempty"`
	Files                     []FileRef   `json:"files,omitempty"`
	Count                     *int        `json:"count,omitempty"`
	Truncated                 bool        `json:"truncated,omitempty"`
	Status                    string      `json:"status,omitempty"`
	Rationale                 string      `json:"rationale,omitempty"`
	RepositoryRootInheritance string      `json:"repository_root_inheritance,omitempty"`
	VCS                       string      `json:"vcs,omitempty"`
	Repository                string      `json:"repository,omitempty"`
	Revision                  string      `json:"revision,omitempty"`
	RefName                   string      `json:"ref,omitempty"`
	Subdirectory              string      `json:"subdirectory,omitempty"`
}

type ClaimSource struct {
	Kind         SourceKind `json:"kind"`
	ID           string     `json:"id"`
	Version      string     `json:"version,omitempty"`
	ConfigDigest string     `json:"config_digest,omitempty"`
}

type Claim struct {
	ID        string      `json:"id"`
	Subject   string      `json:"subject"`
	Predicate Predicate   `json:"predicate"`
	Scope     Scope       `json:"scope"`
	Value     ClaimValue  `json:"value"`
	Source    ClaimSource `json:"source"`
	Evidence  []string    `json:"evidence"`
}

type Observation struct {
	ClaimID       string    `json:"claim_id"`
	RunID         string    `json:"run_id"`
	AcquisitionID string    `json:"acquisition_id,omitempty"`
	ObservedAt    time.Time `json:"observed_at"`
}

type ComparisonStatus string

const (
	Agreement            ComparisonStatus = "agreement"
	Disagreement         ComparisonStatus = "disagreement"
	ScopeDifference      ComparisonStatus = "scope_difference"
	NotComparable        ComparisonStatus = "not_comparable"
	InsufficientEvidence ComparisonStatus = "insufficient_evidence"
	SourceUnavailable    ComparisonStatus = "source_unavailable"
)

type Comparison struct {
	ID              string           `json:"id"`
	Topic           string           `json:"topic"`
	Status          ComparisonStatus `json:"status"`
	ClaimIDs        []string         `json:"claim_ids"`
	Rationale       string           `json:"rationale"`
	SharedLineage   bool             `json:"shared_detector_lineage,omitempty"`
	SuggestedReview string           `json:"suggested_review,omitempty"`
}

type Assurance struct {
	Bytes           string `json:"bytes"`
	ZipStructure    string `json:"zip_structure"`
	ZipVsBaseline   string `json:"zip_vs_baseline"`
	ModVsBaseline   string `json:"mod_vs_baseline"`
	ZipVsSumDB      string `json:"zip_vs_sumdb"`
	ModVsSumDB      string `json:"mod_vs_sumdb"`
	SourceOrigin    string `json:"source_origin"`
	LicenseEvidence string `json:"license_evidence"`
}

type Severity string

const (
	SeverityInfo    Severity = "info"
	SeverityWarning Severity = "warning"
	SeverityError   Severity = "error"
)

type Diagnostic struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
}

type Report struct {
	SchemaVersion     string                     `json:"schema_version"`
	Kind              string                     `json:"kind"`
	Module            Module                     `json:"module"`
	Selection         *Selection                 `json:"selection,omitempty"`
	Run               Run                        `json:"run"`
	Assurance         Assurance                  `json:"assurance"`
	Artifacts         []Artifact                 `json:"artifacts"`
	Acquisitions      []Acquisition              `json:"acquisitions"`
	Verifications     []Verification             `json:"verifications"`
	Claims            []Claim                    `json:"claims"`
	Observations      []Observation              `json:"observations"`
	Comparisons       []Comparison               `json:"comparisons"`
	LicenseConclusion string                     `json:"license_conclusion"`
	Limitations       []string                   `json:"limitations"`
	Diagnostics       []Diagnostic               `json:"diagnostics"`
	SemanticDigest    string                     `json:"semantic_digest"`
	Extensions        map[string]json.RawMessage `json:"extensions,omitempty"`
}

type ReplayLevel string

const (
	LevelNone ReplayLevel = "none"
	L0        ReplayLevel = "L0"
	L1        ReplayLevel = "L1"
	L2        ReplayLevel = "L2"
	L3        ReplayLevel = "L3"
)

type Profile string

const (
	ProfileMinimal Profile = "minimal"
	ProfileFull    Profile = "full"
)

type Attempt struct {
	Path         string     `json:"path"`
	Version      string     `json:"version"`
	Status       Completion `json:"status"`
	ReportDigest string     `json:"report_digest,omitempty"`
	Reason       string     `json:"reason,omitempty"`
}

type ManifestReport struct {
	Digest         string `json:"digest"`
	SizeBytes      int64  `json:"size_bytes"`
	Module         string `json:"module"`
	SemanticDigest string `json:"semantic_digest"`
}

type ManifestBlob struct {
	Digest    string         `json:"digest"`
	SizeBytes int64          `json:"size_bytes"`
	MediaType string         `json:"media_type"`
	Roles     []ArtifactKind `json:"roles"`
	Required  bool           `json:"required"`
	Embedded  bool           `json:"embedded"`
}

type ManifestDocument struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

type BundleManifest struct {
	SchemaVersion string                     `json:"schema_version"`
	Kind          string                     `json:"kind"`
	ToolVersion   string                     `json:"tool_version"`
	Profile       Profile                    `json:"profile"`
	ReplayLevel   ReplayLevel                `json:"replay_level"`
	Reports       []ManifestReport           `json:"reports"`
	Attempts      []Attempt                  `json:"attempts"`
	Blobs         []ManifestBlob             `json:"blobs"`
	Documents     []ManifestDocument         `json:"documents"`
	Limitations   []string                   `json:"limitations"`
	Rights        string                     `json:"rights"`
	Extensions    map[string]json.RawMessage `json:"extensions,omitempty"`
}

type InventoryModule struct {
	RequestedPath    string      `json:"requested_path"`
	RequestedVersion string      `json:"requested_version,omitempty"`
	EffectivePath    string      `json:"effective_path,omitempty"`
	EffectiveVersion string      `json:"effective_version,omitempty"`
	Replacement      Replacement `json:"replacement"`
	Main             bool        `json:"main,omitempty"`
	Indirect         bool        `json:"indirect,omitempty"`
	Collectable      bool        `json:"collectable"`
	Reason           string      `json:"reason,omitempty"`
	ZipPins          []string    `json:"zip_pins,omitempty"`
	ModPins          []string    `json:"mod_pins,omitempty"`
}

type Inventory struct {
	SchemaVersion  string            `json:"schema_version"`
	Kind           string            `json:"kind"`
	ToolVersion    string            `json:"tool_version"`
	CollectedAt    time.Time         `json:"collected_at"`
	Source         string            `json:"source"`
	SourceDigest   string            `json:"source_digest"`
	BaselineDigest string            `json:"baseline_digest,omitempty"`
	Scope          string            `json:"scope"`
	GoVersion      string            `json:"go_version,omitempty"`
	Complete       bool              `json:"complete"`
	Modules        []InventoryModule `json:"modules"`
	UnusedPins     int               `json:"unused_baseline_versions"`
	Limitations    []string          `json:"limitations"`
}
