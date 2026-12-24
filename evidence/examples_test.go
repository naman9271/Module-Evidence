package evidence_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/claims"
	"github.com/naman9271/Module-Evidence/schema"
)

func discard[T any](decode func([]byte) (T, error)) func([]byte) error {
	return func(data []byte) error {
		_, err := decode(data)
		return err
	}
}

var decoders = map[string]func([]byte) error{
	schema.Report: discard(evidence.DecodeReport), schema.BundleManifest: discard(evidence.DecodeBundleManifest), schema.Inventory: discard(evidence.DecodeInventory),
	schema.Corpus: discard(evidence.DecodeCorpus), schema.Assertions: discard(claims.DecodeAssertions), schema.Sidecar: discard(evidence.DecodeSidecar),
	schema.Diff: discard(evidence.DecodeDiff), schema.PolicyResult: discard(evidence.DecodePolicyResult), schema.DatasetRecord: discard(evidence.DecodeDatasetRecord),
	schema.DatasetClaim: discard(evidence.DecodeDatasetClaim), schema.DatasetIndex: discard(evidence.DecodeDatasetManifest), schema.Correction: discard(evidence.DecodeCorrection),
	schema.Verification: discard(evidence.DecodeBundleVerification),
}

func examples(t *testing.T, kind string) map[string][]byte {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("..", "schema", "examples", kind, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string][]byte)
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out[strings.TrimSuffix(filepath.Base(p), ".json")] = data
	}
	return out
}

func TestValidExamples(t *testing.T) {
	list := examples(t, "valid")
	names, err := schema.Names()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		data, ok := list[name]
		if !ok || decoders[name] == nil {
			t.Errorf("schema %s has no valid example or decoder", name)
			continue
		}
		if err := schema.Validate(name, data); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := decoders[name](data); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestT34InvalidExamples(t *testing.T) {
	list := examples(t, "invalid")
	covered := make(map[string]bool)
	for file, data := range list {
		name, _, _ := strings.Cut(file, "--")
		covered[name] = true
		if err := decoders[name](data); err == nil {
			t.Errorf("%s was accepted", file)
		}
	}
	for name := range decoders {
		if !covered[name] {
			t.Errorf("schema %s has no invalid example", name)
		}
	}
}
