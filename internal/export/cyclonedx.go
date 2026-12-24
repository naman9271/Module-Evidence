package export

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/schema"
)

//go:embed schemas/*.json
var schemaFiles embed.FS

const (
	cycloneDXVersion = "1.6"
	propertyPrefix   = "moduleevidence:"
)

type cycloneDX struct {
	schema     *jsonschema.Schema
	licenseIDs map[string]bool
}

var loadCycloneDX = sync.OnceValues(func() (*cycloneDX, error) {
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft7)
	root := ""
	out := &cycloneDX{licenseIDs: make(map[string]bool)}
	for _, name := range []string{"spdx.schema.json", "jsf-0.82.schema.json", "bom-1.6.schema.json"} {
		data, err := schemaFiles.ReadFile("schemas/" + name)
		if err != nil {
			return nil, err
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		id, _ := doc.(map[string]any)["$id"].(string)
		if err := c.AddResource(id, doc); err != nil {
			return nil, err
		}
		root = id
		if name == "spdx.schema.json" {
			var list struct{ Enum []string }
			if err := json.Unmarshal(data, &list); err != nil {
				return nil, err
			}
			for _, l := range list.Enum {
				out.licenseIDs[l] = true
			}
		}
	}
	var err error
	out.schema, err = c.Compile(root)
	return out, err
})

func ValidateCycloneDX(data []byte) error {
	cdx, err := loadCycloneDX()
	if err != nil {
		return err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return err
	}
	return schema.Explain(cdx.schema.Validate(doc))
}

type SidecarRef struct {
	Name   string
	Digest string
}

func (b *BOM) Enrich(reports []Report, sidecar *SidecarRef) ([]byte, error) {
	if b.info.Format != FormatCycloneDX || b.info.SpecVersion != cycloneDXVersion {
		return nil, fmt.Errorf("%w: enrichment writes CycloneDX %s JSON only, this is %s %s; use a sidecar instead", ErrUnsupportedBOM, cycloneDXVersion, b.info.Format, b.info.SpecVersion)
	}
	if hasSignature(b.doc) {
		return nil, ErrSignedBOM
	}
	if err := ValidateCycloneDX(b.raw); err != nil {
		return nil, fmt.Errorf("%w: input does not match the CycloneDX schema: %v", ErrUnsupportedBOM, err)
	}
	cdx, err := loadCycloneDX()
	if err != nil {
		return nil, err
	}
	m := newMatcher(reports)
	changed := false
	for _, c := range b.components {
		r, _, _ := m.find(c)
		if r == nil {
			continue
		}
		cdx.addLicenses(c.node, detectedLicenses(r.Report))
		setProperties(c.node, r)
		changed = true
	}
	if changed && sidecar != nil {
		addReference(b.doc, *sidecar)
	}
	if changed {
		bumpVersion(b.doc)
	}
	out, err := jsonx.Indent(b.doc)
	if err != nil {
		return nil, err
	}
	if err := ValidateCycloneDX(out); err != nil {
		return nil, fmt.Errorf("enriched BOM would not match the CycloneDX schema: %w", err)
	}
	return out, nil
}

func hasSignature(v *jsonx.Value) bool {
	for _, m := range v.Members {
		if m.Key == "signature" && m.Value.Kind == jsonx.Object || hasSignature(m.Value) {
			return true
		}
	}
	for _, item := range v.Items {
		if hasSignature(item) {
			return true
		}
	}
	return false
}

func (cdx *cycloneDX) addLicenses(node *jsonx.Value, ids []string) {
	if len(ids) == 0 {
		return
	}
	ev := node.Get("evidence")
	if ev == nil {
		ev = jsonx.NewObject()
		node.Set("evidence", ev)
	}
	list := ev.Get("licenses")
	if list == nil {
		list = jsonx.NewArray()
		ev.Set("licenses", list)
	}
	have := make(map[string]bool)
	for _, item := range list.Items {
		if item.Get("expression") != nil {
			return
		}
		have[licenseText(item)] = true
	}
	for _, id := range ids {
		if have[id] {
			continue
		}
		field := "id"
		if !cdx.licenseIDs[id] {
			field = "name"
		}
		list.Items = append(list.Items, jsonx.NewObject(jsonx.Member{Key: "license", Value: jsonx.NewObject(jsonx.Member{Key: field, Value: jsonx.NewString(id)})}))
	}
}

func setProperties(node *jsonx.Value, r *Report) {
	list := node.Get("properties")
	if list == nil {
		list = jsonx.NewArray()
		node.Set("properties", list)
	}
	kept := list.Items[:0:0]
	for _, p := range list.Items {
		if !strings.HasPrefix(p.GetString("name"), propertyPrefix) {
			kept = append(kept, p)
		}
	}
	add := func(name, value string) {
		if value != "" {
			kept = append(kept, jsonx.NewObject(
				jsonx.Member{Key: "name", Value: jsonx.NewString(propertyPrefix + name)},
				jsonx.Member{Key: "value", Value: jsonx.NewString(value)},
			))
		}
	}
	for _, a := range r.Report.Artifacts {
		if a.Disposition == evidence.DispositionRejected {
			continue
		}
		switch a.Kind {
		case evidence.ArtifactZip:
			add("go-zip-h1", a.GoH1)
			add("zip-sha256", a.ID)
		case evidence.ArtifactMod:
			add("go-mod-h1", a.GoH1)
		}
	}
	add("report-digest", r.Digest)
	add("semantic-digest", r.Report.SemanticDigest)
	add("completion", string(r.Report.Run.Completion))
	add("zip-vs-sumdb", r.Report.Assurance.ZipVsSumDB)
	add("mod-vs-sumdb", r.Report.Assurance.ModVsSumDB)
	add("license-evidence", r.Report.Assurance.LicenseEvidence)
	add("license-conclusion", r.Report.LicenseConclusion)
	list.Items = kept
}

func addReference(doc *jsonx.Value, ref SidecarRef) {
	list := doc.Get("externalReferences")
	if list == nil {
		list = jsonx.NewArray()
		doc.Set("externalReferences", list)
	}
	kept := list.Items[:0:0]
	for _, item := range list.Items {
		if item.GetString("comment") != referenceComment {
			kept = append(kept, item)
		}
	}
	list.Items = append(kept, jsonx.NewObject(
		jsonx.Member{Key: "type", Value: jsonx.NewString("evidence")},
		jsonx.Member{Key: "url", Value: jsonx.NewString(ref.Name)},
		jsonx.Member{Key: "comment", Value: jsonx.NewString(referenceComment)},
		jsonx.Member{Key: "hashes", Value: jsonx.NewArray(jsonx.NewObject(
			jsonx.Member{Key: "alg", Value: jsonx.NewString("SHA-256")},
			jsonx.Member{Key: "content", Value: jsonx.NewString(strings.TrimPrefix(ref.Digest, "sha256:"))},
		))},
	))
}

const referenceComment = "ModuleEvidence sidecar with file-scoped claims and comparisons"

func bumpVersion(doc *jsonx.Value) {
	n := 1
	if v := doc.Get("version"); v != nil && v.Kind == jsonx.Number {
		if parsed, err := strconv.Atoi(v.Number); err == nil {
			n = parsed
		}
	}
	doc.Set("version", &jsonx.Value{Kind: jsonx.Number, Number: strconv.Itoa(n + 1)})
}
