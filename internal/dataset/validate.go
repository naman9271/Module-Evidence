package dataset

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
)

const maxFileBytes = 1 << 30

var ErrInvalid = errors.New("invalid dataset")

var allowed = []string{RecordsFile, ClaimsFile, CorrectionsFile, CorpusFile, ManifestFile, ChecksumsFile, DictionaryFile, RightsFile}

var forbidden = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"a local file path", regexp.MustCompile(`(^|[^A-Za-z0-9._~%/-]|\\[nrt])(/(home|Users|root|tmp|var|private)/|[A-Za-z]:\\\\|file://)`)},
	{"an e-mail address", regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.(com|org|net|io|dev|edu|gov|de|uk|in)\b`)},
	{"a credential", regexp.MustCompile(`(?i)(gh[pousr]_[a-z0-9]{20,}|github_pat_|AKIA[0-9A-Z]{16}|-----BEGIN|"authorization"|xox[abp]-)`)},
	{"URL credentials", regexp.MustCompile(`https?://[^/"\s]+:[^/"\s]+@`)},
}

type validation struct {
	dir      string
	files    map[string][]byte
	manifest *evidence.DatasetManifest
	corpus   *evidence.Corpus
	records  []evidence.DatasetRecord
	claims   []evidence.DatasetClaim
}

func Validate(dir string) (*evidence.DatasetManifest, error) {
	v := &validation{dir: dir, files: make(map[string][]byte)}
	for _, step := range []func() error{v.read, v.checkManifest, v.checkSums, v.checkCorpus, v.checkRecords, v.checkClaims, v.checkMeasures, v.checkCorrections, v.checkContent} {
		if err := step(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	}
	return v.manifest, nil
}

func (v *validation) read() error {
	entries, err := os.ReadDir(v.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !slices.Contains(allowed, e.Name()) || !e.Type().IsRegular() {
			return fmt.Errorf("unexpected entry %q; only the listed metadata files may be published", e.Name())
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		if info.Size() > maxFileBytes {
			return fmt.Errorf("%s is larger than %d bytes", e.Name(), maxFileBytes)
		}
		if v.files[e.Name()], err = os.ReadFile(filepath.Join(v.dir, e.Name())); err != nil {
			return err
		}
	}
	for _, name := range allowed {
		if _, ok := v.files[name]; !ok {
			return fmt.Errorf("%s is missing", name)
		}
	}
	return nil
}

func (v *validation) checkManifest() error {
	m, err := evidence.DecodeDatasetManifest(v.files[ManifestFile])
	if err != nil {
		return err
	}
	v.manifest = m
	listed := make(map[string]bool)
	for _, f := range m.Files {
		data, ok := v.files[f.Name]
		if !ok || listed[f.Name] {
			return fmt.Errorf("manifest lists %q wrongly", f.Name)
		}
		listed[f.Name] = true
		if jsonx.Digest(data) != f.Digest || int64(len(data)) != f.SizeBytes {
			return fmt.Errorf("%s does not match the manifest", f.Name)
		}
		if n := bytes.Count(data, []byte("\n")); strings.HasSuffix(f.Name, ".ndjson") && n != f.Records {
			return fmt.Errorf("%s has %d records, the manifest says %d", f.Name, n, f.Records)
		}
	}
	for _, name := range allowed {
		if !listed[name] && name != ManifestFile && name != ChecksumsFile {
			return fmt.Errorf("manifest does not list %s", name)
		}
	}
	return nil
}

func (v *validation) checkSums() error {
	seen := make(map[string]bool)
	for line := range strings.Lines(string(v.files[ChecksumsFile])) {
		sum, name, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "  ")
		data, known := v.files[name]
		if !ok || !known || name == ChecksumsFile || seen[name] {
			return fmt.Errorf("%s has a bad line", ChecksumsFile)
		}
		seen[name] = true
		if "sha256:"+sum != jsonx.Digest(data) {
			return fmt.Errorf("%s does not match %s", name, ChecksumsFile)
		}
	}
	if len(seen) != len(allowed)-1 {
		return fmt.Errorf("%s does not cover every file", ChecksumsFile)
	}
	return nil
}

func (v *validation) checkCorpus() error {
	if jsonx.Digest(v.files[CorpusFile]) != v.manifest.CorpusDigest {
		return errors.New("corpus_digest does not match corpus.json")
	}
	c, err := evidence.DecodeCorpus(v.files[CorpusFile])
	if err != nil {
		return err
	}
	v.corpus = c
	if c.Name != v.manifest.Name || c.Version != v.manifest.Version || c.SelectionMethod != v.manifest.SelectionMethod {
		return errors.New("the manifest and corpus.json describe different datasets")
	}
	return nil
}

func order(a, b evidence.DatasetModuleKey) int {
	return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Version, b.Version))
}

func (v *validation) checkRecords() error {
	strata := make(map[evidence.DatasetModuleKey]string)
	for _, m := range v.corpus.Modules {
		strata[evidence.DatasetModuleKey{Path: m.Path, Version: m.Version}] = m.Stratum
	}
	var last evidence.DatasetModuleKey
	err := eachLine(RecordsFile, v.files[RecordsFile], func(line []byte) error {
		r, err := evidence.DecodeDatasetRecord(line)
		if err != nil {
			return err
		}
		key := evidence.DatasetModuleKey{Path: r.Module.Path, Version: r.Module.Version}
		if len(v.records) > 0 && order(last, key) >= 0 {
			return errors.New("records are not sorted or not unique")
		}
		last = key
		if stratum, ok := strata[key]; !ok || stratum != r.Stratum {
			return fmt.Errorf("%s is not in the corpus with stratum %q", r.Module, r.Stratum)
		}
		for _, s := range r.Sources {
			if o := origins[s.Kind]; o.host == "" || s.Attribution != o.text && s.Attribution != o.other {
				return fmt.Errorf("source %s has no approved attribution", s.Kind)
			}
		}
		for _, x := range r.Comparisons {
			if id, err := evidence.ComparisonID(x); err != nil || id != x.ID {
				return fmt.Errorf("comparison %s does not match its content", x.ID)
			}
			for _, id := range x.ClaimIDs {
				if !slices.Contains(r.ClaimIDs, id) {
					return fmt.Errorf("comparison %s refers to an unknown claim", x.ID)
				}
			}
		}
		v.records = append(v.records, *r)
		return nil
	})
	if err != nil {
		return err
	}
	if len(v.records) != len(strata) {
		return fmt.Errorf("the corpus has %d modules but there are %d records", len(strata), len(v.records))
	}
	return nil
}

func (v *validation) checkClaims() error {
	byModule := make(map[evidence.DatasetModuleKey][]evidence.Claim)
	modules := make(map[evidence.DatasetModuleKey]evidence.Module)
	for _, r := range v.records {
		modules[evidence.DatasetModuleKey{Path: r.Module.Path, Version: r.Module.Version}] = r.Module
	}
	err := eachLine(ClaimsFile, v.files[ClaimsFile], func(line []byte) error {
		c, err := evidence.DecodeDatasetClaim(line)
		if err != nil {
			return err
		}
		m, ok := modules[c.Module]
		if !ok || c.Claim.Subject != m.String() {
			return fmt.Errorf("claim %s belongs to no record", c.Claim.ID)
		}
		if redact(*c).Redacted != nil && len(c.Redacted) == 0 {
			return fmt.Errorf("claim %s contains text that must be redacted", c.Claim.ID)
		}
		if len(c.Redacted) == 0 {
			if id, err := evidence.ClaimID(m, c.Claim); err != nil || id != c.Claim.ID {
				return fmt.Errorf("claim %s does not match its content", c.Claim.ID)
			}
		}
		byModule[c.Module] = append(byModule[c.Module], c.Claim)
		v.claims = append(v.claims, *c)
		return nil
	})
	if err != nil {
		return err
	}
	for _, r := range v.records {
		list := byModule[evidence.DatasetModuleKey{Path: r.Module.Path, Version: r.Module.Version}]
		if ids := evidence.ClaimIDs(list); len(ids) != len(list) || !slices.Equal(ids, r.ClaimIDs) {
			return fmt.Errorf("the claims listed for %s do not match claims.ndjson", r.Module)
		}
		if r.SemanticDigest == "" {
			continue
		}
		if digest, err := evidence.SemanticDigest(list); err != nil || digest != r.SemanticDigest {
			return fmt.Errorf("semantic_digest of %s does not match its claims", r.Module)
		}
	}
	return nil
}

func (v *validation) checkMeasures() error {
	counts, quality := measure(v.records, v.claims)
	if !reflect.DeepEqual(counts, v.manifest.Counts) || !reflect.DeepEqual(quality, v.manifest.Quality) {
		return errors.New("counts or quality figures do not match the records")
	}
	if !slices.Equal(attributions(v.records), v.manifest.Attribution) {
		return errors.New("the attribution does not match the sources of the records")
	}
	from, to := period(v.records)
	if !from.Equal(v.manifest.CapturedFrom) || !to.Equal(v.manifest.CapturedTo) {
		return errors.New("the capture period does not match the records")
	}
	return nil
}

func (v *validation) checkCorrections() error {
	list, err := decodeCorrections(v.files[CorrectionsFile])
	if err != nil {
		return err
	}
	current := make(map[string]bool)
	for _, c := range v.claims {
		current[c.Claim.ID] = true
	}
	seen := make(map[string]bool)
	for _, c := range list {
		if seen[c.ID] {
			return fmt.Errorf("correction %s is listed twice", c.ID)
		}
		seen[c.ID] = true
		if c.Action == "supersede" && (c.SupersededBy == c.ClaimID || !current[c.SupersededBy]) {
			return fmt.Errorf("correction %s names a replacement claim that is not in this dataset", c.ID)
		}
	}
	return nil
}

func (v *validation) checkContent() error {
	for _, name := range []string{RecordsFile, ClaimsFile, CorrectionsFile, CorpusFile, ManifestFile} {
		for _, f := range forbidden {
			if hit := f.pattern.Find(v.files[name]); hit != nil {
				return fmt.Errorf("%s contains %s", name, f.name)
			}
		}
	}
	return nil
}
