package main

import (
	"bytes"
	"strings"
	"testing"
)

const samples = "../../testdata/bundles/"

func TestRun(t *testing.T) {
	var out bytes.Buffer
	if err := run(t.Context(), &out, samples+"full.bundle", samples+"config.yaml"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"level L3", "example.test/greeting@v1.0.0", "file LICENSE: text detected as MIT", "file LICENSE: text detected as ISC", "api.deps.dev/v3 says MIT"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if err := run(t.Context(), &out, samples+"tampered.bundle", samples+"config.yaml"); err == nil {
		t.Error("a tampered bundle was accepted")
	}
}
