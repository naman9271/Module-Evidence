package dataset

import (
	"bytes"
	"cmp"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/version"
)

const (
	RecordsFile     = "records.ndjson"
	ClaimsFile      = "claims.ndjson"
	CorrectionsFile = "corrections.ndjson"
	CorpusFile      = "corpus.json"
	ManifestFile    = "manifest.json"
	ChecksumsFile   = "SHA256SUMS"
	DictionaryFile  = "DATA_DICTIONARY.md"
	RightsFile      = "RIGHTS.md"

	DefaultLicense = "CC-BY-4.0"
)

var (
	ErrRights  = errors.New("evidence may not be published")
	ErrMissing = errors.New("frozen evidence does not cover the corpus")

	//go:embed DATA_DICTIONARY.md
	dictionary []byte
	//go:embed RIGHTS.md
	rights []byte
)

type origin struct {
	host  string
	text  string
	other string
}

var origins = map[evidence.SourceKind]origin{
	evidence.SourceModuleProxy: {
		"proxy.golang.org", "Go module mirror (proxy.golang.org): hashes and facts derived from module files; the files themselves are not redistributed",
		"Another module proxy, not proxy.golang.org: hashes and facts derived from module files; the files themselves are not redistributed",
	},
	evidence.SourceChecksumDB: {
		"sum.golang.org", "Go checksum database (sum.golang.org): hash comparison results",
		"Another checksum database, not sum.golang.org: hash comparison results",
	},
	evidence.SourceDepsDev: {
		"api.deps.dev", "deps.dev API by Google, generated data under CC-BY 4.0; reformatted into claims",
		"Another server with the deps.dev API, not api.deps.dev: data reformatted into claims, terms not known",
	},
}

func attribution(a evidence.Acquisition) string {
	o := origins[a.Source]
	if u, err := url.Parse(a.Endpoint); err != nil || u.Scheme != "https" || u.Host != o.host {
		return o.other
	}
	return o.text
}

type Input struct {
	Corpus        []byte
	Reports       []*evidence.Report
	Attempts      []evidence.Attempt
	CaptureDigest string
	Corrections   []byte
	License       string
}

type Output struct {
	Manifest *evidence.DatasetManifest
	Digest   string
	files    map[string][]byte
}

func Build(in Input) (*Output, error) {
	corpus, err := evidence.DecodeCorpus(in.Corpus)
	if err != nil {
		return nil, err
	}
	records, claims, err := transform(corpus, in.Reports, in.Attempts)
	if err != nil {
		return nil, err
	}
	out := &Output{files: map[string][]byte{CorpusFile: in.Corpus, DictionaryFile: dictionary, RightsFile: rights}}
	if out.files[RecordsFile], err = lines(records); err != nil {
		return nil, err
	}
	if out.files[ClaimsFile], err = lines(claims); err != nil {
		return nil, err
	}
	corrections, err := decodeCorrections(in.Corrections)
	if err != nil {
		return nil, err
	}
	if out.files[CorrectionsFile], err = lines(corrections); err != nil {
		return nil, err
	}
	m := &evidence.DatasetManifest{
		SchemaVersion: evidence.SchemaVersion, Kind: evidence.KindDatasetManifest, Name: corpus.Name, Version: corpus.Version,
		ToolVersion: version.Tool, CorpusDigest: jsonx.Digest(in.Corpus), CaptureDigest: in.CaptureDigest,
		SelectionMethod: corpus.SelectionMethod, License: cmp.Or(in.License, DefaultLicense), Attribution: []string{}, Files: []evidence.DatasetFile{},
	}
	m.Counts, m.Quality = measure(records, claims)
	m.CapturedFrom, m.CapturedTo = period(records)
	m.Attribution = attributions(records)
	counts := map[string]int{RecordsFile: len(records), ClaimsFile: len(claims), CorrectionsFile: len(corrections)}
	for _, name := range out.names() {
		data := out.files[name]
		m.Files = append(m.Files, evidence.DatasetFile{Name: name, Digest: jsonx.Digest(data), SizeBytes: int64(len(data)), Records: counts[name]})
	}
	if out.files[ManifestFile], err = evidence.Encode(m); err != nil {
		return nil, err
	}
	out.Manifest, out.Digest = m, jsonx.Digest(out.files[ManifestFile])
	var sums bytes.Buffer
	for _, name := range out.names() {
		fmt.Fprintf(&sums, "%s  %s\n", strings.TrimPrefix(jsonx.Digest(out.files[name]), "sha256:"), name)
	}
	out.files[ChecksumsFile] = sums.Bytes()
	return out, nil
}

func attributions(records []evidence.DatasetRecord) []string {
	out := []string{}
	for _, r := range records {
		for _, s := range r.Sources {
			out = append(out, s.Attribution)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (o *Output) names() []string {
	names := make([]string, 0, len(o.files))
	for name := range o.files {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func (o *Output) Write(dir string) error {
	if _, err := os.Lstat(dir); err == nil {
		return fmt.Errorf("%w: %s", os.ErrExist, dir)
	}
	tmp, err := os.MkdirTemp(filepath.Dir(filepath.Clean(dir)), ".dataset-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for name, data := range o.files {
		if err := os.WriteFile(filepath.Join(tmp, name), data, 0o644); err != nil {
			return err
		}
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	if _, err := Validate(tmp); err != nil {
		return fmt.Errorf("the built dataset does not validate: %w", err)
	}
	return os.Rename(tmp, dir)
}

func lines[T any](list []T) ([]byte, error) {
	buf := []byte{}
	for _, item := range list {
		line, err := jsonx.MarshalLine(item)
		if err != nil {
			return nil, err
		}
		buf = append(buf, line...)
	}
	return buf, nil
}

func transform(corpus *evidence.Corpus, reports []*evidence.Report, attempts []evidence.Attempt) ([]evidence.DatasetRecord, []evidence.DatasetClaim, error) {
	byName := make(map[string]*evidence.Report)
	for _, r := range reports {
		if byName[r.Module.String()] != nil {
			return nil, nil, fmt.Errorf("%w: two reports for %s", ErrMissing, r.Module)
		}
		byName[r.Module.String()] = r
	}
	tried := make(map[string]evidence.Attempt)
	for _, a := range attempts {
		tried[a.Path+"@"+a.Version] = a
	}
	modules := slices.Clone(corpus.Modules)
	slices.SortFunc(modules, func(a, b evidence.CorpusModule) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Version, b.Version))
	})
	records := make([]evidence.DatasetRecord, 0, len(modules))
	claims := []evidence.DatasetClaim{}
	for _, m := range modules {
		name := m.Path + "@" + m.Version
		r := byName[name]
		if r == nil {
			a, ok := tried[name]
			if !ok {
				return nil, nil, fmt.Errorf("%w: no attempt was recorded for %s", ErrMissing, name)
			}
			records = append(records, failedRecord(m, a))
			continue
		}
		if err := publishable(r); err != nil {
			return nil, nil, err
		}
		records = append(records, record(m, r))
		for _, c := range r.Claims {
			claims = append(claims, redact(evidence.DatasetClaim{
				SchemaVersion: evidence.SchemaVersion, Kind: evidence.KindDatasetClaim,
				Module: evidence.DatasetModuleKey{Path: m.Path, Version: m.Version}, Claim: c,
			}))
		}
	}
	return records, claims, nil
}

func publishable(r *evidence.Report) error {
	for _, a := range r.Acquisitions {
		if origins[a.Source].host == "" {
			return fmt.Errorf("%w: %s was collected from %s, only public sources with known terms are allowed", ErrRights, r.Module, a.Source)
		}
	}
	for _, c := range r.Claims {
		if c.Source.Kind == evidence.SourceUserDocument {
			return fmt.Errorf("%w: %s contains claims from a supplied document", ErrRights, r.Module)
		}
	}
	return nil
}

const (
	fieldExpression = "expression"
	fieldOtherIDs   = "other_ids"
	fieldRationale  = "rationale"
	fieldRawText    = "raw_text"
)

func redact(c evidence.DatasetClaim) evidence.DatasetClaim {
	v := &c.Claim.Value
	if v.Rationale != "" {
		v.Rationale = ""
		c.Redacted = append(c.Redacted, fieldRationale)
	}
	if invalid(c.Claim) {
		if v.RawText != "" {
			v.RawText = ""
			c.Redacted = append(c.Redacted, fieldRawText)
		}
		if v.Expression != "" {
			v.Expression = ""
			c.Redacted = append(c.Redacted, fieldExpression)
		}
		if len(v.OtherIDs) > 0 {
			v.OtherIDs = nil
			c.Redacted = append(c.Redacted, fieldOtherIDs)
		}
	}
	slices.Sort(c.Redacted)
	return c
}

func invalid(c evidence.Claim) bool {
	return c.Value.Valid != nil && !*c.Value.Valid
}

func checkRedaction(c evidence.DatasetClaim) error {
	c.Redacted = slices.Clone(c.Redacted)
	marked := len(c.Redacted)
	if len(redact(c).Redacted) != marked {
		return fmt.Errorf("claim %s contains text that must be redacted", c.Claim.ID)
	}
	for _, field := range c.Redacted {
		allowed := false
		switch field {
		case fieldRationale:
			allowed = c.Claim.Predicate == evidence.PredicateRetraction || c.Claim.Predicate == evidence.PredicateDeprecation
		case fieldRawText, fieldExpression, fieldOtherIDs:
			allowed = invalid(c.Claim)
		}
		if !allowed {
			return fmt.Errorf("claim %s is marked as redacted in %q, which holds no free text", c.Claim.ID, field)
		}
	}
	return nil
}

func failedRecord(m evidence.CorpusModule, a evidence.Attempt) evidence.DatasetRecord {
	return evidence.DatasetRecord{
		SchemaVersion: evidence.SchemaVersion, Kind: evidence.KindDatasetRecord,
		Module:  evidence.Module{Ecosystem: "go", Path: m.Path, Version: m.Version},
		Stratum: m.Stratum, Status: evidence.Incomplete, Reason: a.Reason,
		Artifacts: []evidence.DatasetArtifact{}, ClaimIDs: []string{}, Sources: []evidence.DatasetSource{},
		Comparisons: []evidence.Comparison{}, Limitations: []string{"no_report_collected"},
	}
}

func record(m evidence.CorpusModule, r *evidence.Report) evidence.DatasetRecord {
	observed := r.Run.StartedAt
	assurance := r.Assurance
	d := r.Run.Detector
	rec := evidence.DatasetRecord{
		SchemaVersion: evidence.SchemaVersion, Kind: evidence.KindDatasetRecord, Module: r.Module, Stratum: m.Stratum,
		Status: r.Run.Completion, Reason: strings.Join(r.Run.IncompleteCause, ", "), ObservedAt: &observed,
		Artifacts: []evidence.DatasetArtifact{}, ClaimIDs: evidence.ClaimIDs(r.Claims), SemanticDigest: r.SemanticDigest,
		Sources: []evidence.DatasetSource{}, Assurance: &assurance, Comparisons: r.Comparisons, Limitations: r.Limitations,
		Detector: &evidence.DatasetDetector{ID: d.ID, Version: d.Version, ConfigDigest: d.ConfigDigest, SPDXListVersion: d.SPDXListVersion},
	}
	if r.Run.Completion == evidence.Rejected {
		rec.Reason = strings.Join(r.IntegrityProblems(), ", ")
	}
	seen := make(map[evidence.DatasetArtifact]bool)
	for _, a := range r.Artifacts {
		item := evidence.DatasetArtifact{Kind: a.Kind, SHA256: a.ID, SizeBytes: a.SizeBytes, GoH1: a.GoH1}
		if !seen[item] {
			seen[item] = true
			rec.Artifacts = append(rec.Artifacts, item)
		}
	}
	for _, a := range r.Acquisitions {
		rec.Sources = append(rec.Sources, evidence.DatasetSource{ID: string(a.Kind), Kind: a.Source, ObservedAt: a.ObservedAt, Attribution: attribution(a)})
	}
	return rec
}

func measure(records []evidence.DatasetRecord, claims []evidence.DatasetClaim) (evidence.DatasetCounts, evidence.DatasetQuality) {
	c := evidence.DatasetCounts{Attempted: len(records), Claims: len(claims)}
	q := evidence.DatasetQuality{CoverageDenominator: len(records)}
	known := make(map[evidence.DatasetModuleKey]map[string]bool)
	for _, r := range records {
		switch r.Status {
		case evidence.Complete:
			c.Complete++
		case evidence.Rejected:
			c.Rejected++
		default:
			c.Incomplete++
		}
		c.Comparisons += len(r.Comparisons)
		for _, x := range r.Comparisons {
			switch x.Status {
			case evidence.Agreement:
				q.ComparablePairs++
			case evidence.Disagreement:
				q.ComparablePairs++
				q.SameScopeDisagreements++
			case evidence.ScopeDifference:
				q.ScopeDifferences++
			case evidence.InsufficientEvidence:
				q.InsufficientEvidence++
			case evidence.SourceUnavailable:
				q.SourcesUnavailable++
			}
		}
		digests := make(map[string]bool)
		for _, a := range r.Artifacts {
			digests[a.SHA256] = true
		}
		known[evidence.DatasetModuleKey{Path: r.Module.Path, Version: r.Module.Version}] = digests
	}
	q.CoverageNumerator = c.Complete
	for _, x := range claims {
		if resolvable(x, known[x.Module]) {
			q.ClaimsWithResolvableEvidence++
		}
	}
	return c, q
}

func resolvable(c evidence.DatasetClaim, digests map[string]bool) bool {
	if len(c.Claim.Evidence) == 0 {
		return false
	}
	return !slices.ContainsFunc(c.Claim.Evidence, func(id string) bool { return !digests[id] })
}

func period(records []evidence.DatasetRecord) (from, to time.Time) {
	for _, r := range records {
		for _, s := range r.Sources {
			if from.IsZero() || s.ObservedAt.Before(from) {
				from = s.ObservedAt
			}
			if s.ObservedAt.After(to) {
				to = s.ObservedAt
			}
		}
	}
	return from.UTC(), to.UTC()
}

func decodeCorrections(data []byte) ([]evidence.Correction, error) {
	out := []evidence.Correction{}
	err := eachLine(CorrectionsFile, data, func(line []byte) error {
		c, err := evidence.DecodeCorrection(line)
		if err == nil {
			out = append(out, *c)
		}
		return err
	})
	return out, err
}

func eachLine(name string, data []byte, fn func([]byte) error) error {
	if len(data) == 0 {
		return nil
	}
	if data[len(data)-1] != '\n' {
		return fmt.Errorf("%s does not end with a newline", name)
	}
	for n, line := range bytes.Split(data[:len(data)-1], []byte("\n")) {
		if err := fn(line); err != nil {
			return fmt.Errorf("%s line %d: %w", name, n+1, err)
		}
	}
	return nil
}
