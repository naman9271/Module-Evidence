package inspector_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/dataset"
	"github.com/naman9271/Module-Evidence/internal/testkit"
	"github.com/naman9271/Module-Evidence/internal/testkit/capture"
	"github.com/naman9271/Module-Evidence/internal/testkit/texts"
	"github.com/naman9271/Module-Evidence/schema"
)

const (
	samplesDir  = "../testdata/bundles"
	examplesDir = "../schema/examples"
	bomDir      = "../testdata/sbom"
)

func sampleModule(version, license string) testkit.Module {
	const path = "example.test/greeting"
	files := map[string]string{
		"go.mod":      "module " + path + "\n\ngo 1.21\n",
		"greeting.go": "// SPDX-License-Identifier: MIT\n\npackage greeting\n\nfunc Hello() string { return \"hello\" }\n",
		"LICENSE":     license,
	}
	entries := testkit.Entries(path, version, files)
	for n := range entries {
		entries[n].Store = true
	}
	return testkit.Module{Path: path, Version: version, DepsDev: testkit.DepsDev(path, version, "MIT"), Files: files, Zip: testkit.RawZip(entries)}
}

type sample struct {
	config config.Config
	yaml   []byte
	runs   []*inspector.Result
	insp   *inspector.Inspector
}

func makeSample(t *testing.T) sample {
	t.Helper()
	holder := "2026 ModuleEvidence sample authors"
	srv := testkit.NewSample(t, sampleModule("v1.0.0", texts.MIT(holder)), sampleModule("v1.1.0", texts.License("ISC")))
	cfg := srv.Config()
	cfg.Name = "sample"
	cfg.Sources = config.Sources{SumDB: true, SumDBProof: true, DepsDev: true, Lifecycle: true}
	n := 0
	i := capture.Inspector(t, cfg, func(o *inspector.Options) {
		o.NewRunID = func() string { n++; return fmt.Sprintf("sample-run-%d", n) }
	})
	s := sample{config: cfg, insp: i}
	for _, v := range []string{"v1.0.0", "v1.1.0"} {
		s.runs = append(s.runs, capture.Run(t, i, inspector.Request{Path: "example.test/greeting", Version: v}))
	}
	doc := map[string]any{
		"version": 1, "name": "sample",
		"verification": map[string]any{"sumdb": cfg.Verification.SumDB},
	}
	var err error
	if s.yaml, err = yaml.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	return s
}

func save(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	data, err := evidence.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func sampleBOM(m evidence.Module) []byte {
	return fmt.Appendf(nil, `{
  "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "greeting",
      "name": "%s",
      "version": "%s",
      "purl": "%s"
    },
    {
      "type": "library",
      "bom-ref": "left-pad",
      "name": "left-pad",
      "version": "1.3.0",
      "purl": "pkg:npm/left-pad@1.3.0"
    }
  ]
}
`, m.Path, m.Version, m.PURL)
}

func TestUpdateSamples(t *testing.T) {
	if os.Getenv("MODULEEVIDENCE_UPDATE_SAMPLES") == "" {
		t.Skip("set MODULEEVIDENCE_UPDATE_SAMPLES=1 to rewrite the committed samples")
	}
	s := makeSample(t)
	ctx := t.Context()
	attempts := func(list []*inspector.Result) (out []evidence.Attempt) {
		for _, r := range list {
			out = append(out, inspector.Outcome{Request: inspector.Request{Path: r.Report.Module.Path, Version: r.Report.Module.Version}, Result: r}.Attempt())
		}
		return out
	}
	save(t, filepath.Join(samplesDir, "config.yaml"), s.yaml)
	var manifest *evidence.BundleManifest
	var digest string
	for name, c := range map[string]struct {
		profile evidence.Profile
		runs    []*inspector.Result
	}{"full.bundle": {evidence.ProfileFull, s.runs}, "minimal.bundle": {evidence.ProfileMinimal, s.runs}, "before.bundle": {evidence.ProfileFull, s.runs[:1]}, "after.bundle": {evidence.ProfileFull, s.runs[1:]}} {
		info, err := s.insp.WriteBundle(ctx, filepath.Join(samplesDir, name), c.runs, attempts(c.runs), inspector.BundleOptions{Profile: c.profile, Overwrite: true})
		if err != nil {
			t.Fatal(err)
		}
		if name == "full.bundle" {
			manifest, digest = info.Manifest, info.Digest
		}
	}
	save(t, filepath.Join(samplesDir, "full.bundle.digest"), []byte(digest+"\n"))
	full, err := os.ReadFile(filepath.Join(samplesDir, "full.bundle"))
	if err != nil {
		t.Fatal(err)
	}
	save(t, filepath.Join(samplesDir, "tampered.bundle"), bytes.Replace(full, []byte(`return "hello"`), []byte(`return "hullo"`), 1))
	tampered, err := os.ReadFile(filepath.Join(samplesDir, "tampered.bundle"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(full, tampered) {
		tampered[len(tampered)/2] ^= 1
		save(t, filepath.Join(samplesDir, "tampered.bundle"), tampered)
	}

	v, err := inspector.VerifyBundle(ctx, filepath.Join(samplesDir, "full.bundle"), inspector.VerifyOptions{Config: s.config, ManifestPin: digest, Replay: true})
	if err != nil {
		t.Fatal(err)
	}
	set := func(runs ...*inspector.Result) inspector.EvidenceSet {
		return inspector.EvidenceSet{Digest: digest, Results: runs, ReplayLevel: evidence.L2}
	}
	p, err := inspector.EvaluatePolicy(set(s.runs...), config.Default(), inspector.PolicyOptions{Now: capture.Now})
	if err != nil {
		t.Fatal(err)
	}
	list := "{\"Path\":\"example.test/app\",\"Main\":true}\n{\"Path\":\"example.test/greeting\",\"Version\":\"v1.0.0\"}\n{\"Path\":\"example.test/local\",\"Version\":\"v0.1.0\",\"Replace\":{\"Path\":\"../local\"}}\n"
	inv, err := inspector.ReadInventory(strings.NewReader(list), inspector.InventoryOptions{GoVersion: "go1.26.0", Now: capture.Now})
	if err != nil {
		t.Fatal(err)
	}
	bom := sampleBOM(s.runs[0].Report.Module)
	e, err := inspector.Enrich(bom, set(s.runs[0]), inspector.EnrichOptions{SidecarName: "enriched.cdx.json.evidence.json"})
	if err != nil {
		t.Fatal(err)
	}
	save(t, filepath.Join(bomDir, "app.cdx.json"), bom)
	save(t, filepath.Join(bomDir, "enriched.cdx.json"), e.BOM)
	save(t, filepath.Join(bomDir, "enriched.cdx.json.evidence.json"), e.SidecarData)

	corpus := encode(t, evidence.Corpus{
		SchemaVersion: evidence.SchemaVersion, Kind: evidence.KindCorpus, Name: "sample", Version: "0.1.0", SelectionMethod: "synthetic modules written for this repository",
		Modules: []evidence.CorpusModule{{Path: "example.test/greeting", Version: "v1.0.0", Stratum: "ordinary"}, {Path: "example.test/greeting", Version: "v1.1.0", Stratum: "ordinary", Rationale: "licence differs from v1.0.0"}},
	})
	correction := encode(t, evidence.Correction{
		SchemaVersion: evidence.SchemaVersion, Kind: evidence.KindCorrection, ID: "C-0001", Date: "2026-01-03", Action: "withdraw", ClaimID: s.runs[0].Report.Claims[0].ID,
		Module: evidence.DatasetModuleKey{Path: "example.test/greeting", Version: "v1.0.0"}, Explanation: "example of a withdrawn claim",
	})
	line := new(bytes.Buffer)
	if err := json.Compact(line, correction); err != nil {
		t.Fatal(err)
	}
	built, err := dataset.Build(dataset.Input{Corpus: corpus, Reports: set(s.runs...).Reports(), CaptureDigest: digest, Corrections: append(line.Bytes(), '\n')})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "dataset")
	if err := built.Write(dir); err != nil {
		t.Fatal(err)
	}
	first := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		head, _, _ := bytes.Cut(data, []byte("\n"))
		var out bytes.Buffer
		if err := json.Indent(&out, head, "", "  "); err != nil {
			t.Fatal(err)
		}
		out.WriteByte('\n')
		return out.Bytes()
	}
	assertions := []byte(`{
  "schema_version": "0.1.0",
  "kind": "assertions",
  "source": {"id": "team-review", "description": "statements collected by hand"},
  "assertions": [
    {"path": "example.test/greeting", "version": "v1.0.0", "expression": "MIT", "scope": {"kind": "module_version"}}
  ]
}
`)
	for name, data := range map[string][]byte{
		schema.Report: s.runs[0].Data, schema.BundleManifest: encode(t, manifest), schema.Verification: encode(t, v), schema.Inventory: encode(t, inv),
		schema.Diff: encode(t, inspector.Diff(set(s.runs[0]), set(s.runs[1]))), schema.PolicyResult: encode(t, p), schema.Sidecar: e.SidecarData, schema.Corpus: corpus,
		schema.DatasetIndex: encode(t, built.Manifest), schema.DatasetRecord: first(dataset.RecordsFile), schema.DatasetClaim: first(dataset.ClaimsFile),
		schema.Correction: correction, schema.Assertions: assertions,
	} {
		save(t, filepath.Join(examplesDir, "valid", name+".json"), data)
	}
}

func TestSamplesAreCurrent(t *testing.T) {
	s := makeSample(t)
	committed, manifest, _, err := inspector.ReadBundle(filepath.Join(samplesDir, "full.bundle"))
	if err != nil {
		t.Fatal(err)
	}
	if len(committed) != len(s.runs) || manifest.ReplayLevel != evidence.L2 {
		t.Fatalf("%d reports, level %s", len(committed), manifest.ReplayLevel)
	}
	for n, r := range s.runs {
		if committed[n].Report.SemanticDigest != r.Report.SemanticDigest {
			t.Errorf("%s: the committed sample has other claims; a detector or format change needs a version bump and new samples", r.Report.Module)
		}
	}
}

func TestT30T32CommittedBundles(t *testing.T) {
	cfg, err := config.Load(filepath.Join(samplesDir, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	pin, err := os.ReadFile(filepath.Join(samplesDir, "full.bundle.digest"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := inspector.VerifyBundle(t.Context(), filepath.Join(samplesDir, "full.bundle"), inspector.VerifyOptions{Config: cfg, ManifestPin: strings.TrimSpace(string(pin)), Replay: true})
	if err != nil || !v.Passed || v.AchievedLevel != evidence.L3 {
		t.Errorf("full: %+v %v", v, err)
	}
	if v, err = inspector.VerifyBundle(t.Context(), filepath.Join(samplesDir, "minimal.bundle"), inspector.VerifyOptions{Config: cfg, Replay: true}); err != nil || v.AchievedLevel != evidence.L0 {
		t.Errorf("minimal: %+v %v", v, err)
	}
	if v, err = inspector.VerifyBundle(t.Context(), filepath.Join(samplesDir, "tampered.bundle"), inspector.VerifyOptions{Config: cfg, Replay: true}); err == nil && v.Passed {
		t.Errorf("tampered: %+v", v)
	}
}
