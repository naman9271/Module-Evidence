package identity

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/mod/module"
)

func TestT01T03T04T05Parse(t *testing.T) {
	for in, ok := range map[string]bool{
		"golang.org/x/mod@v0.22.0":                           true,
		"github.com/BurntSushi/toml@v1.4.0":                  true,
		"example.org/m/v2@v2.0.0":                            true,
		"gopkg.in/yaml.v3@v3.0.1":                            true,
		"example.org/m@v3.0.0+incompatible":                  true,
		"example.org/m@v0.0.0-20240102030405-abcdef123456":   true,
		"example.org/m@v1.2.4-0.20240102030405-abcdef123456": true,
		"example.org/m@v1.0.0-rc.1":                          true,
		"example.org/m@v2.0.0":                               false,
		"example.org/m/v2@v3.0.0":                            false,
		"example.org/m/v2@v2.0.0+incompatible":               false,
		"example.org/m@v1.0.0+incompatible":                  false,
		"example.org/m@v1.0.0+build":                         false,
		"example.org/m@v1.0":                                 false,
		"example.org/m@1.0.0":                                false,
		"example.org/m@v01.0.0":                              false,
		"example.org/m@latest":                               false,
		"example.org/m@upgrade":                              false,
		"example.org/m@main":                                 false,
		"example.org/m@":                                     false,
		"example.org/m":                                      false,
		"@v1.0.0":                                            false,
		"":                                                   false,
		"example.org/../m@v1.0.0":                            false,
		"/example.org/m@v1.0.0":                              false,
		"example.org//m@v1.0.0":                              false,
		"./m@v1.0.0":                                         false,
		"example.org/m@v1.0.0/../v2":                         false,
		"example.org/m@v1.0.0?x=1":                           false,
		"fmt@v1.0.0":                                         false,
		"example.org/m\n@v1.0.0":                             false,
		"example.org/m@v1.0.0@v1.0.0":                        false,
		"example.org/%2e%2e/m@v1.0.0":                        false,
	} {
		ref, err := Parse(in)
		if (err == nil) != ok {
			t.Errorf("Parse(%q) error = %v, want ok = %v", in, err, ok)
		}
		if err != nil && !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q) error %v is not ErrInvalid", in, err)
		}
		if err == nil && ref.String() != in {
			t.Errorf("Parse(%q) = %q", in, ref)
		}
	}
}

func TestT02EscapedKeepsCase(t *testing.T) {
	ref, err := New("github.com/BurntSushi/toml", "v1.4.0-RC1")
	if err != nil {
		t.Fatal(err)
	}
	path, version, err := ref.Escaped()
	if err != nil || path != "github.com/!burnt!sushi/toml" || version != "v1.4.0-!r!c1" {
		t.Fatalf("Escaped() = %q %q %v", path, version, err)
	}
	lower, err := New("github.com/burntsushi/toml", "v1.4.0-RC1")
	if err != nil {
		t.Fatal(err)
	}
	if lower == ref {
		t.Fatal("identities that differ by case are equal")
	}
}

func TestPURLRoundTrip(t *testing.T) {
	for _, in := range []Ref{
		{"golang.org/x/mod", "v0.22.0"}, {"example.org/m/v2", "v2.1.0"}, {"example.org/m", "v3.0.0+incompatible"},
		{"gopkg.in/yaml.v3", "v3.0.1"}, {"example.org/m", "v0.0.0-20240102030405-abcdef123456"},
	} {
		s, err := in.PURL()
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParsePURL(s)
		if err != nil || p.Path != in.Path || p.Version != in.Version || p.Subpath != "" {
			t.Errorf("%s -> %s -> %+v, %v", in, s, p, err)
		}
	}
}

func TestPURLForms(t *testing.T) {
	p, err := ParsePURL("pkg:golang/github.com/BurntSushi/toml@v1.4.0?type=module#internal/tz")
	if err != nil || p.Path != "github.com/BurntSushi/toml" || p.Version != "v1.4.0" || p.Subpath != "internal/tz" {
		t.Fatalf("%+v, %v", p, err)
	}
	p, err = ParsePURL("pkg:golang/example.org/m@v3.0.0%2Bincompatible")
	if err != nil || p.Version != "v3.0.0+incompatible" {
		t.Fatalf("%+v, %v", p, err)
	}
	for _, bad := range []string{"", "pkg:npm/left-pad@1.0.0", "golang.org/x/mod@v0.22.0", "pkg:golang/%zz@v1.0.0"} {
		if _, err := ParsePURL(bad); err == nil {
			t.Errorf("ParsePURL(%q) succeeded", bad)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"golang.org/x/mod@v0.22.0", "example.org/M/v2@v2.0.0-Pre", "a/../b@v1.0.0", "x@latest", "example.org/m@v3.0.0+incompatible"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ref, err := Parse(s)
		if err != nil {
			return
		}
		path, version, err := ref.Escaped()
		if err != nil {
			t.Fatalf("%q parsed but cannot be escaped: %v", s, err)
		}
		if slices.Contains(strings.Split(path, "/"), "..") || strings.ContainsAny(path+version, "?#%\\ \n") || strings.HasPrefix(path, "/") || path != strings.ToLower(path) {
			t.Fatalf("%q escapes to unsafe %q %q", s, path, version)
		}
		back, err := module.UnescapePath(path)
		if err != nil || back != ref.Path {
			t.Fatalf("%q does not survive escaping: %q %v", ref.Path, back, err)
		}
		if _, err := ref.PURL(); err != nil {
			t.Fatalf("%q has no purl: %v", s, err)
		}
	})
}
