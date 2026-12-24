package dataset_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/dataset"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/testkit/capture"
)

func corpus(t *testing.T, reports []*evidence.Report) []byte {
	t.Helper()
	c := evidence.Corpus{SchemaVersion: evidence.SchemaVersion, Kind: evidence.KindCorpus, Name: "small", Version: "0.1.0", SelectionMethod: "chosen by hand"}
	for _, r := range reports {
		c.Modules = append(c.Modules, evidence.CorpusModule{Path: r.Module.Path, Version: r.Module.Version, Stratum: "test"})
	}
	data, err := evidence.Encode(c)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func input(t *testing.T, names ...string) dataset.Input {
	reports := capture.Reports(t, names...)
	return dataset.Input{Corpus: corpus(t, reports), Reports: reports, CaptureDigest: jsonx.Digest([]byte("capture"))}
}

func write(t *testing.T, in dataset.Input) (string, *dataset.Output) {
	t.Helper()
	out, err := dataset.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "dataset")
	if err := out.Write(dir); err != nil {
		t.Fatal(err)
	}
	return dir, out
}

func TestT52OnlyMetadataIsPublished(t *testing.T) {
	dir, out := write(t, input(t, "root-mit", "spdx-invalid-expression", "later-retraction", "custom-license", "log-mismatch"))
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(string(data), "PK") {
			t.Errorf("%s is an archive", e.Name())
		}
		all.Write(data)
	}
	for _, text := range []string{"Permission is hereby granted", "Redistribution and use", os.TempDir() + "/"} {
		if strings.Contains(all.String(), text) {
			t.Errorf("the dataset contains %q", text)
		}
	}
	claims, err := os.ReadFile(filepath.Join(dir, dataset.ClaimsFile))
	if err != nil {
		t.Fatal(err)
	}
	redacted := 0
	for line := range strings.Lines(string(claims)) {
		c, err := evidence.DecodeDatasetClaim([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		if c.Claim.Value.Rationale != "" || c.Claim.Value.Valid != nil && !*c.Claim.Value.Valid && c.Claim.Value.RawText != "" {
			t.Errorf("free text was published: %+v", c)
		}
		if len(c.Redacted) > 0 {
			redacted++
		}
	}
	if redacted < 2 {
		t.Errorf("%d claims are marked as redacted", redacted)
	}
	if n := out.Manifest.Counts; n.Attempted != 5 || n.Rejected != 1 || n.Claims == 0 || out.Manifest.License != dataset.DefaultLicense {
		t.Errorf("%+v", out.Manifest)
	}
}

func TestT52RightsAreChecked(t *testing.T) {
	if _, err := dataset.Build(input(t, "head-assertion")); !errors.Is(err, dataset.ErrRights) {
		t.Errorf("claims from a supplied document: %v", err)
	}
	in := input(t, "root-mit")
	in.Reports[0].Acquisitions[0].Source = evidence.SourceLocalFile
	if _, err := dataset.Build(in); !errors.Is(err, dataset.ErrRights) {
		t.Errorf("a local file: %v", err)
	}
}

func TestInvalidTagsAreRemovedFromEveryField(t *testing.T) {
	dir, _ := write(t, input(t, "spdx-invalid-expression"))
	data, err := os.ReadFile(filepath.Join(dir, dataset.ClaimsFile))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for line := range strings.Lines(string(data)) {
		c, err := evidence.DecodeDatasetClaim([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		v := c.Claim.Value
		if v.Valid == nil || *v.Valid {
			continue
		}
		found = true
		if v.RawText+v.Expression != "" || len(v.OtherIDs) != 0 || !slices.Contains(c.Redacted, "raw_text") {
			t.Errorf("%+v", c)
		}
	}
	if !found {
		t.Error("the fixture has no invalid tag")
	}
}

func TestAttributionFollowsTheSource(t *testing.T) {
	in := input(t, "root-mit")
	_, out := write(t, in)
	if !strings.Contains(strings.Join(out.Manifest.Attribution, "\n"), "not proxy.golang.org") {
		t.Errorf("a test server is presented as the public mirror: %q", out.Manifest.Attribution)
	}
	hosts := map[evidence.SourceKind]string{
		evidence.SourceModuleProxy: "https://proxy.golang.org/x", evidence.SourceChecksumDB: "https://sum.golang.org", evidence.SourceDepsDev: "https://api.deps.dev/x",
	}
	for i, a := range in.Reports[0].Acquisitions {
		in.Reports[0].Acquisitions[i].Endpoint = hosts[a.Source]
	}
	_, out = write(t, in)
	for _, text := range out.Manifest.Attribution {
		if strings.Contains(text, "Another") {
			t.Errorf("a public source is not named: %q", text)
		}
	}
}

func TestMissingEvidence(t *testing.T) {
	in := input(t, "root-mit", "no-license")
	in.Reports = in.Reports[:1]
	if _, err := dataset.Build(in); !errors.Is(err, dataset.ErrMissing) {
		t.Errorf("%v, want ErrMissing", err)
	}
}

func TestBuildIsDeterministic(t *testing.T) {
	in := input(t, "root-mit", "two-licenses", "no-license")
	a, err := dataset.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	in.Reports[0], in.Reports[2] = in.Reports[2], in.Reports[0]
	b, err := dataset.Build(in)
	if err != nil || a.Digest != b.Digest {
		t.Errorf("%s %s %v", a.Digest, b.Digest, err)
	}
}

func seal(t *testing.T, dir string) {
	t.Helper()
	path := filepath.Join(dir, dataset.ManifestFile)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m := new(evidence.DatasetManifest)
	if err := json.Unmarshal(data, m); err != nil {
		t.Fatal(err)
	}
	sums := ""
	for i, f := range m.Files {
		content, err := os.ReadFile(filepath.Join(dir, f.Name))
		if err != nil {
			t.Fatal(err)
		}
		m.Files[i].Digest, m.Files[i].SizeBytes = jsonx.Digest(content), int64(len(content))
		if strings.HasSuffix(f.Name, ".ndjson") {
			m.Files[i].Records = strings.Count(string(content), "\n")
		}
		if f.Name == dataset.CorpusFile {
			m.CorpusDigest = jsonx.Digest(content)
		}
		sums += fmt.Sprintf("%s  %s\n", strings.TrimPrefix(jsonx.Digest(content), "sha256:"), f.Name)
	}
	if data, err = evidence.Encode(m); err != nil {
		t.Fatal(err)
	}
	sums += fmt.Sprintf("%s  %s\n", strings.TrimPrefix(jsonx.Digest(data), "sha256:"), dataset.ManifestFile)
	for name, content := range map[string]string{dataset.ManifestFile: string(data), dataset.ChecksumsFile: sums} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestValidateFindsChanges(t *testing.T) {
	replace := func(name, old, new string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			t.Helper()
			path := filepath.Join(dir, name)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), old) {
				t.Fatalf("%s has no %q", name, old)
			}
			if err := os.WriteFile(path, []byte(strings.Replace(string(data), old, new, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	create := func(name, text string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	claim := `{"action":"withdraw","claim_id":"` + jsonx.Digest(nil) + `","date":"2026-01-02","explanation":"TEXT","id":"C-0001","kind":"correction","module":{"path":"example.org/m","version":"v1.0.0"},"schema_version":"0.1.0"}` + "\n"
	in := input(t, "root-mit", "no-license")
	for name, c := range map[string]struct {
		change func(*testing.T, string)
		seal   bool
	}{
		"unsealed change":    {replace(dataset.DictionaryFile, "a", "b"), false},
		"extra file":         {create("module.zip", "PK"), false},
		"claim value":        {replace(dataset.ClaimsFile, `"MIT"`, `"ISC"`), true},
		"claim removed":      {func(t *testing.T, dir string) { dropLine(t, filepath.Join(dir, dataset.ClaimsFile)) }, true},
		"record removed":     {func(t *testing.T, dir string) { dropLine(t, filepath.Join(dir, dataset.RecordsFile)) }, true},
		"record status":      {replace(dataset.RecordsFile, `"status":"complete"`, `"status":"incomplete"`), true},
		"stratum":            {replace(dataset.RecordsFile, `"stratum":"test"`, `"stratum":"other"`), true},
		"attribution":        {replace(dataset.RecordsFile, `"attribution":"Another module proxy`, `"attribution":"Someone`), true},
		"e-mail address":     {create(dataset.CorrectionsFile, strings.Replace(claim, "TEXT", "ask someone@example.org", 1)), true},
		"path in a sentence": {create(dataset.CorrectionsFile, strings.Replace(claim, "TEXT", "open /home/someone/x: no such file", 1)), true},
		"listed sources":     {replace(dataset.ManifestFile, "Another module proxy", "The best module proxy"), true},
		"local path":         {create(dataset.CorrectionsFile, strings.Replace(claim, "TEXT", "/home/someone/x", 1)), true},
		"access token":       {create(dataset.CorrectionsFile, strings.Replace(claim, "TEXT", "ghp_abcdefghijklmnopqrstuvwxyz", 1)), true},
		"repeated id":        {create(dataset.CorrectionsFile, claim+claim), true},
		"dangling successor": {create(dataset.CorrectionsFile, strings.Replace(claim, `"withdraw",`, `"supersede","superseded_by":"`+jsonx.Digest([]byte("x"))+`",`, 1)), true},
	} {
		dir, _ := write(t, in)
		c.change(t, dir)
		if c.seal {
			seal(t, dir)
		}
		if _, err := dataset.Validate(dir); !errors.Is(err, dataset.ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	dir, _ := write(t, in)
	create(dataset.CorrectionsFile, claim)(t, dir)
	seal(t, dir)
	if _, err := dataset.Validate(dir); err != nil {
		t.Errorf("a dataset with a proper correction: %v", err)
	}
}

func dropLine(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(data), "\n")
	if err := os.WriteFile(path, []byte(rest), 0o600); err != nil {
		t.Fatal(err)
	}
}
