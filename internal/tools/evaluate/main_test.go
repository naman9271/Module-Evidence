package main

import (
	"path/filepath"
	"strings"
	"testing"
)

const root = "../../.."

func TestPublishedNumbers(t *testing.T) {
	for _, c := range []struct {
		args []string
		want []string
	}{
		{
			[]string{"-labels", filepath.Join(root, "corpus/labels/reviewed-v0.1.0.json"), filepath.Join(root, "dataset/v0.1.0/reviewed")},
			[]string{"complete records: 40 of 40", "equal identifier sets: 39 of 40", "474 of 474", "agree: 59 of 60", "none to measure"},
		},
		{
			[]string{filepath.Join(root, "dataset/v0.1.0/snapshot")},
			[]string{"complete records: 295 of 300", "equal identifier sets: 286 of 294", "3173 of 3173", "none to measure"},
		},
	} {
		var out strings.Builder
		if err := run(c.args, &out); err != nil {
			t.Fatal(err)
		}
		for _, want := range c.want {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%v: no %q in\n%s", c.args, want, out.String())
			}
		}
	}
}

func TestWrongUse(t *testing.T) {
	for _, args := range [][]string{nil, {"a", "b"}, {t.TempDir()}, {"-labels", "none", filepath.Join(root, "dataset/v0.1.0/reviewed")}} {
		if err := run(args, &strings.Builder{}); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
}
