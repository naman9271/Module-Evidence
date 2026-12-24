package lifecycle

import (
	"errors"
	"strings"
	"testing"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
)

func TestControllingVersion(t *testing.T) {
	for list, want := range map[string]string{
		"v1.0.0\nv1.10.0\nv1.9.0\n":                          "v1.10.0",
		"v1.0.0\nv1.1.0-rc.1\n":                              "v1.0.0",
		"v0.1.0-a\nv0.1.0-b\n":                               "v0.1.0-b",
		"v1.0.0\nv5.0.0+incompatible\n":                      "v1.0.0",
		"v5.0.0+incompatible\nv4.0.0+incompatible\n":         "v5.0.0+incompatible",
		"v1.0.0 2020-01-01T00:00:00Z\n":                      "v1.0.0",
		"junk\nv1.0\nv1.0.0-20200101000000-abcdefabcdef\n\n": "",
		`{"Version":"v0.0.0-20200101000000-abcdefabcdef"}`:   "v0.0.0-20200101000000-abcdefabcdef",
		`{"Version":"master"}`:                               "",
		`{"Version":`:                                        "",
		"":                                                   "",
	} {
		got, err := ControllingVersion("example.org/m", []byte(list))
		if got != want || (err == nil) != (want != "") {
			t.Errorf("ControllingVersion(%q) = %q, %v, want %q", list, got, err, want)
		}
	}
	if _, err := ControllingVersion("example.org/m", nil); !errors.Is(err, ErrNoVersions) {
		t.Errorf("%v", err)
	}
}

func TestT46Claims(t *testing.T) {
	latest := "// Deprecated: use example.org/n\nmodule example.org/m\n\nretract (\n\tv1.0.1 // broken build\n\t[v1.2.0, v1.3.0]\n)\nunknown directive\n"
	for version, want := range map[string]string{"v1.0.0": "none_observed", "v1.0.1": "retracted", "v1.2.5": "retracted", "v1.4.0": "none_observed"} {
		m := evidence.Module{Ecosystem: "go", Path: "example.org/m", Version: version}
		list, err := Claims(m, "v1.4.0", []byte(latest), jsonx.Digest([]byte(latest)))
		if err != nil || len(list) != 2 {
			t.Fatalf("%+v %v", list, err)
		}
		r, d := list[0], list[1]
		if r.Value.Status != want || r.Scope.ControllingVersion != "v1.4.0" || r.Scope.Kind != evidence.ScopeModuleLine {
			t.Errorf("%s: %+v, want %s", version, r, want)
		}
		if d.Value.Status != "deprecated" || !strings.Contains(d.Value.Rationale, "example.org/n") {
			t.Errorf("%+v", d)
		}
	}
	if _, err := Claims(evidence.Module{Path: "example.org/m", Version: "v1.0.0"}, "v1.0.0", []byte("module \"\n"), jsonx.Digest(nil)); err == nil {
		t.Error("a malformed go.mod was accepted")
	}
}

func TestRationaleIsBounded(t *testing.T) {
	if got := clip(" " + strings.Repeat("é", 900) + "\xff"); len([]rune(got)) != 500 {
		t.Errorf("%d runes", len([]rune(got)))
	}
}
