package spdx

import (
	"slices"
	"testing"
)

func TestLookup(t *testing.T) {
	if ListVersion() == "" {
		t.Fatal("no list version")
	}
	if id, deprecated, ok := Lookup("apache-2.0"); !ok || deprecated || id != "Apache-2.0" {
		t.Errorf("%q %v %v", id, deprecated, ok)
	}
	if id, deprecated, ok := Lookup("GPL-2.0"); !ok || !deprecated || id != "GPL-2.0" {
		t.Errorf("%q %v %v", id, deprecated, ok)
	}
	for _, s := range []string{"", "BSD", "Apache 2.0", "LicenseRef-x"} {
		if _, _, ok := Lookup(s); ok {
			t.Errorf("Lookup(%q) succeeded", s)
		}
	}
}

func TestT23ParseExpression(t *testing.T) {
	for in, want := range map[string]string{
		"MIT":                         "MIT",
		"mit or apache-2.0":           "MIT OR Apache-2.0",
		"MIT OR Apache-2.0 AND ISC":   "MIT OR Apache-2.0 AND ISC",
		"(MIT OR Apache-2.0) AND ISC": "(MIT OR Apache-2.0) AND ISC",
		"GPL-2.0-or-later WITH Classpath-exception-2.0": "GPL-2.0-or-later WITH Classpath-exception-2.0",
		"GPL-2.0+":                   "GPL-2.0+",
		"LicenseRef-Custom":          "LicenseRef-Custom",
		"DocumentRef-a:LicenseRef-b": "DocumentRef-a:LicenseRef-b",
	} {
		e, err := ParseExpression(in)
		if err != nil || e.Normalized != want {
			t.Errorf("ParseExpression(%q) = %q, %v; want %q", in, e.Normalized, err, want)
		}
		again, err := ParseExpression(e.Normalized)
		if err != nil || again.Normalized != e.Normalized {
			t.Errorf("%q is not stable: %q %v", in, again.Normalized, err)
		}
	}
	for _, bad := range []string{"", "MIT Apache-2.0", "MIT OR", "AND MIT", "(MIT", "MIT)", "MIT WITH", "MIT/Apache-2.0", "MIT WITH MIT OR", "()", "MIT; rm"} {
		if e, err := ParseExpression(bad); err == nil {
			t.Errorf("ParseExpression(%q) = %+v, want an error", bad, e)
		}
	}
}

func TestExpressionIdentifiers(t *testing.T) {
	e, err := ParseExpression("(MIT OR Made-Up-1.0) AND MIT AND LicenseRef-x")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(e.Licenses, []string{"MIT"}) || !slices.Equal(e.Unknown, []string{"LicenseRef-x", "Made-Up-1.0"}) || !e.Compound {
		t.Errorf("%+v", e)
	}
}

func FuzzParseExpression(f *testing.F) {
	for _, s := range []string{"MIT OR Apache-2.0", "((MIT))", "GPL-2.0-only WITH Classpath-exception-2.0", "DocumentRef-a:LicenseRef-b", "((((("} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		e, err := ParseExpression(s)
		if err != nil {
			return
		}
		again, err := ParseExpression(e.Normalized)
		if err != nil || again.Normalized != e.Normalized {
			t.Fatalf("%q normalizes to %q, which gives %q %v", s, e.Normalized, again.Normalized, err)
		}
	})
}
