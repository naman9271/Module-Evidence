package export_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/export"
	"github.com/naman9271/Module-Evidence/internal/testkit/capture"
)

const bom = `{
  "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", "version": 3,
  "metadata": {"component": {"type": "application", "name": "app", "x-unknown-kept": null}},
  "components": [
    {"type": "library", "bom-ref": "a", "name": "MODULE", "version": "VERSION", "purl": "pkg:golang/MODULE@VERSION?type=module", "licenses": [{"license": {"id": "ISC"}}], "properties": [{"name": "team:note", "value": "keep"}]},
    {"type": "library", "bom-ref": "b", "name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"},
    {"type": "library", "bom-ref": "c", "name": "example.org/none", "version": "v1.0.0", "purl": "pkg:golang/example.org/none@v1.0.0"},
    {"type": "library", "bom-ref": "d", "name": "nopurl"}
  ],
  "dependencies": [{"ref": "a", "dependsOn": ["b"]}]
}`

func bomFor(r *evidence.Report) string {
	s := strings.Replace(bom, `, "x-unknown-kept": null`, "", 1)
	return strings.NewReplacer("MODULE", r.Module.Path, "VERSION", r.Module.Version).Replace(s)
}

func set(results ...*inspector.Result) inspector.EvidenceSet {
	return inspector.EvidenceSet{Results: results}
}

func object(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestT49MatchingComponent(t *testing.T) {
	res := capture.Fixture(t, "root-mit")
	e, err := inspector.Enrich([]byte(bomFor(res.Report)), set(res), inspector.EnrichOptions{SidecarName: "app.evidence.json"})
	if err != nil {
		t.Fatal(err)
	}
	if err := export.ValidateCycloneDX(e.BOM); err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.DecodeSidecar(e.SidecarData); err != nil {
		t.Fatal(err)
	}
	doc := object(t, e.BOM)
	a := doc["components"].([]any)[0].(map[string]any)
	if lic := a["licenses"].([]any)[0].(map[string]any)["license"].(map[string]any)["id"]; lic != "ISC" {
		t.Errorf("the declared licence became %v", lic)
	}
	found := a["evidence"].(map[string]any)["licenses"].([]any)[0].(map[string]any)["license"].(map[string]any)["id"]
	if found != "MIT" {
		t.Errorf("evidence licence = %v", found)
	}
	props := map[string]string{}
	for _, p := range a["properties"].([]any) {
		props[p.(map[string]any)["name"].(string)] = p.(map[string]any)["value"].(string)
	}
	if props["team:note"] != "keep" || props["moduleevidence:report-digest"] != res.Digest || props["moduleevidence:license-conclusion"] != evidence.NoAssertion || !strings.HasPrefix(props["moduleevidence:go-zip-h1"], "h1:") {
		t.Errorf("%v", props)
	}
	if doc["version"].(float64) != 4 || len(doc["externalReferences"].([]any)) != 1 {
		t.Errorf("version %v, references %v", doc["version"], doc["externalReferences"])
	}
	if s := e.Sidecar; len(s.Components) != 1 || s.Components[0].Reference != "a" || len(s.Components[0].FieldConflicts) != 1 || len(s.UnmatchedComponents) != 3 {
		t.Errorf("%+v", s)
	}
}

func TestT50UnrelatedPartsArePreserved(t *testing.T) {
	res := capture.Fixture(t, "root-mit")
	in := bomFor(res.Report)
	e, err := inspector.Enrich([]byte(in), set(res), inspector.EnrichOptions{})
	if err != nil {
		t.Fatal(err)
	}
	before, after := object(t, []byte(in)), object(t, e.BOM)
	for _, key := range []string{"serialNumber", "metadata", "dependencies", "bomFormat", "specVersion"} {
		if x, y := encode(t, before[key]), encode(t, after[key]); x != y {
			t.Errorf("%s changed from %s to %s", key, x, y)
		}
	}
	for n := 1; n < 4; n++ {
		if x, y := encode(t, before["components"].([]any)[n]), encode(t, after["components"].([]any)[n]); x != y {
			t.Errorf("component %d changed from %s to %s", n, x, y)
		}
	}
}

func encode(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestT50SignedInput(t *testing.T) {
	res := capture.Fixture(t, "root-mit")
	signature := `"signature": {"algorithm": "ES256", "value": "AAAA"}`
	for name, signed := range map[string]string{
		"document":  strings.Replace(bomFor(res.Report), `"version": 3,`, `"version": 3, `+signature+`,`, 1),
		"component": strings.Replace(bomFor(res.Report), `"name": "left-pad",`, `"name": "left-pad", `+signature+`,`, 1),
	} {
		if _, err := inspector.Enrich([]byte(signed), set(res), inspector.EnrichOptions{}); !errors.Is(err, inspector.ErrSignedBOM) {
			t.Errorf("%s: %v, want ErrSignedBOM", name, err)
		}
		e, err := inspector.Enrich([]byte(signed), set(res), inspector.EnrichOptions{SidecarOnly: true})
		if err != nil || e.BOM != nil || len(e.Sidecar.Components) != 1 {
			t.Errorf("%s: sidecar for a signed BOM: %v", name, err)
		}
	}
}

func TestEnrichTwiceDoesNotAccumulate(t *testing.T) {
	res := capture.Fixture(t, "root-mit")
	opts := inspector.EnrichOptions{SidecarName: "s.json"}
	first, err := inspector.Enrich([]byte(bomFor(res.Report)), set(res), opts)
	if err != nil {
		t.Fatal(err)
	}
	second, err := inspector.Enrich(first.BOM, set(res), opts)
	if err != nil {
		t.Fatal(err)
	}
	a, b := object(t, first.BOM), object(t, second.BOM)
	if encode(t, a["components"]) != encode(t, b["components"]) || len(b["externalReferences"].([]any)) != 1 {
		t.Error("a second run changed the components again")
	}
}

func TestMatchingIsExact(t *testing.T) {
	upper := capture.Fixture(t, "uppercase-path")
	path, version := upper.Report.Module.Path, upper.Report.Module.Version
	for name, c := range map[string]struct {
		component string
		basis     string
		reason    string
	}{
		"purl":              {`{"type":"library","name":"x","purl":"pkg:golang/` + path + `@` + version + `"}`, "purl", ""},
		"lowercased purl":   {`{"type":"library","name":"` + path + `","version":"` + version + `","purl":"pkg:golang/` + strings.ToLower(path) + `@` + version + `"}`, "name_and_version", ""},
		"lowercase only":    {`{"type":"library","name":"` + strings.ToLower(path) + `","purl":"pkg:golang/` + strings.ToLower(path) + `@` + version + `"}`, "", "letter case"},
		"other version":     {`{"type":"library","name":"x","purl":"pkg:golang/` + path + `@v9.9.9"}`, "", "other versions"},
		"package":           {`{"type":"library","name":"x","purl":"pkg:golang/` + path + `@` + version + `#sub"}`, "", "inside a module"},
		"versions disagree": {`{"type":"library","name":"x","version":"v0.0.9","purl":"pkg:golang/` + path + `@` + version + `"}`, "", "disagree"},
		"broken purl":       {`{"type":"library","name":"x","purl":"pkg:golang/%zz"}`, "", "cannot be parsed"},
	} {
		doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[` + c.component + `]}`
		e, err := inspector.Enrich([]byte(doc), set(upper), inspector.EnrichOptions{SidecarOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		s := e.Sidecar
		if c.basis != "" {
			if len(s.Components) != 1 || s.Components[0].MatchBasis != c.basis {
				t.Errorf("%s: %+v", name, s)
			}
			continue
		}
		if len(s.UnmatchedComponents) != 1 || !strings.Contains(s.UnmatchedComponents[0].Reason, c.reason) || len(s.UnmatchedReports) != 1 {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

func TestNameWithOtherLetterCaseIsNotMatched(t *testing.T) {
	lower := capture.Fixture(t, "root-mit")
	path, version := lower.Report.Module.Path, lower.Report.Module.Version
	dir, base, _ := strings.Cut(path, "/")
	purl := `","purl":"pkg:golang/` + path + `@` + version + `"}`
	for name, c := range map[string]struct {
		component string
		matched   bool
	}{
		"same name":       {`{"type":"library","name":"` + path + purl, true},
		"last element":    {`{"type":"library","name":"` + base + purl, true},
		"group and name":  {`{"type":"library","group":"` + dir + `","name":"` + base + purl, true},
		"other case":      {`{"type":"library","name":"` + strings.ToUpper(path[:1]) + path[1:] + purl, false},
		"other last part": {`{"type":"library","name":"` + strings.ToUpper(base) + purl, false},
		"other group":     {`{"type":"library","group":"` + strings.ToUpper(dir) + `","name":"` + base + purl, false},
	} {
		doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[` + c.component + `]}`
		e, err := inspector.Enrich([]byte(doc), set(lower), inspector.EnrichOptions{SidecarOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		if got := len(e.Sidecar.Components) == 1; got != c.matched {
			t.Errorf("%s: matched %v: %+v", name, got, e.Sidecar.UnmatchedComponents)
		}
	}
}

func TestRejectedEvidenceGivesNoHashes(t *testing.T) {
	res := capture.Fixture(t, "log-mismatch")
	e, err := inspector.Enrich([]byte(bomFor(res.Report)), set(res), inspector.EnrichOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(e.BOM), "go-zip-h1") || !strings.Contains(string(e.BOM), `"rejected"`) {
		t.Error("a rejected file is described as evidence")
	}
}

func TestSPDXSidecar(t *testing.T) {
	res := capture.Fixture(t, "root-mit")
	m := res.Report.Module
	doc := `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","documentNamespace":"https://example.org/doc","packages":[
{"SPDXID":"SPDXRef-a","name":"` + m.Path + `","versionInfo":"` + m.Version + `","licenseDeclared":"NOASSERTION","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"` + m.PURL + `"}]},
{"SPDXID":"SPDXRef-b","name":"other","licenseDeclared":"MIT"}]}`
	e, err := inspector.Enrich([]byte(doc), set(res), inspector.EnrichOptions{SidecarOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if s := e.Sidecar; s.BOM.Format != export.FormatSPDX || len(s.Components) != 1 || s.Components[0].Reference != "SPDXRef-a" || s.Components[0].DeclaredLicenses != nil || len(s.UnmatchedComponents) != 1 {
		t.Errorf("%+v", s)
	}
	if _, err := inspector.Enrich([]byte(doc), set(res), inspector.EnrichOptions{}); !errors.Is(err, inspector.ErrUnsupportedBOM) {
		t.Errorf("%v", err)
	}
}

func TestUnsupportedInput(t *testing.T) {
	for name, bad := range map[string]string{
		"empty": "", "xml": "<bom/>", "other json": "{}", "spdx 3": `{"spdxVersion":"SPDX-3.0"}`, "no version": `{"bomFormat":"CycloneDX"}`,
		"repeated key": `{"bomFormat":"CycloneDX","bomFormat":"CycloneDX","specVersion":"1.6"}`,
	} {
		if _, err := export.ReadBOM([]byte(bad)); !errors.Is(err, export.ErrUnsupportedBOM) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, doc := range map[string]string{
		"older version": `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1}`,
		"invalid":       `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"name":"no type"}]}`,
	} {
		if _, err := inspector.Enrich([]byte(doc), set(), inspector.EnrichOptions{}); !errors.Is(err, inspector.ErrUnsupportedBOM) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNestedComponents(t *testing.T) {
	res := capture.Fixture(t, "root-mit")
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"application","name":"app","components":[{"type":"library","name":"x","purl":"` + res.Report.Module.PURL + `"}]}]}`
	e, err := inspector.Enrich([]byte(doc), set(res), inspector.EnrichOptions{})
	if err != nil || len(e.Sidecar.Components) != 1 || !slices.Contains(strings.Split(string(e.BOM), `"`), "moduleevidence:completion") {
		t.Errorf("%v", err)
	}
}
