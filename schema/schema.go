package schema

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

const (
	Report         = "report"
	BundleManifest = "bundle-manifest"
	Inventory      = "inventory"
	Corpus         = "corpus"
	Assertions     = "assertions"
	Sidecar        = "sidecar"
	Diff           = "diff"
	PolicyResult   = "policy-result"
	DatasetRecord  = "dataset-record"
	DatasetClaim   = "dataset-claim"
	DatasetIndex   = "dataset-manifest"
	Correction     = "correction"
	Verification   = "bundle-verification"
)

//go:embed v0.1/*.json
var files embed.FS

const dir = "v0.1"

var compile = sync.OnceValues(func() (map[string]*jsonschema.Schema, error) {
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	names, err := Names()
	if err != nil {
		return nil, err
	}
	urls := make(map[string]string)
	for _, name := range names {
		data, err := Raw(name)
		if err != nil {
			return nil, err
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		id, _ := doc.(map[string]any)["$id"].(string)
		if id == "" {
			return nil, fmt.Errorf("schema %s has no $id", name)
		}
		if err := c.AddResource(id, doc); err != nil {
			return nil, err
		}
		urls[name] = id
	}
	out := make(map[string]*jsonschema.Schema)
	for name, id := range urls {
		s, err := c.Compile(id)
		if err != nil {
			return nil, err
		}
		out[name] = s
	}
	return out, nil
})

func Names() ([]string, error) {
	entries, err := fs.ReadDir(files, dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		names = append(names, strings.TrimSuffix(e.Name(), ".schema.json"))
	}
	return names, nil
}

func Raw(name string) ([]byte, error) {
	return files.ReadFile(path.Join(dir, name+".schema.json"))
}

func Validate(name string, data []byte) error {
	schemas, err := compile()
	if err != nil {
		return err
	}
	s, ok := schemas[name]
	if !ok {
		return fmt.Errorf("unknown schema %q", name)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return err
	}
	return Explain(s.Validate(doc))
}

func Explain(err error) error {
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return err
	}
	for len(ve.Causes) > 0 {
		ve = ve.Causes[0]
	}
	p := message.NewPrinter(language.English)
	return fmt.Errorf("schema violation at /%s: %s", strings.Join(ve.InstanceLocation, "/"), ve.ErrorKind.LocalizedString(p))
}
