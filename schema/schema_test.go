package schema

import "testing"

func TestEverySchemaCompiles(t *testing.T) {
	schemas, err := compile()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{Report, BundleManifest, Inventory, Corpus, Assertions, Sidecar, Diff, PolicyResult, DatasetRecord, DatasetClaim, DatasetIndex, Correction, Verification} {
		if schemas[name] == nil {
			t.Errorf("schema %s is missing", name)
		}
	}
}
