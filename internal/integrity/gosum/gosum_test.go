package gosum

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/naman9271/Module-Evidence/internal/identity"
)

const (
	h1a = "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	h1b = "h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="
)

func TestT11Parse(t *testing.T) {
	b, err := Parse([]byte("example.org/m v1.0.0 " + h1a + "\nexample.org/m v1.0.0/go.mod " + h1b + "\n\nexample.org/n v1.0.0/go.mod " + h1b + "\nexample.org/bad latest " + h1a + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	p := b.Lookup(identity.Ref{Path: "example.org/m", Version: "v1.0.0"})
	if !slices.Equal(p.Zip, []string{h1a}) || !slices.Equal(p.Mod, []string{h1b}) {
		t.Errorf("%+v", p)
	}
	n := b.Lookup(identity.Ref{Path: "example.org/n", Version: "v1.0.0"})
	if n.Zip != nil || !slices.Equal(n.Mod, []string{h1b}) {
		t.Errorf("%+v", n)
	}
	if b.Ignored != 1 || len(b.Refs()) != 2 || b.Refs()[0].Path != "example.org/m" {
		t.Errorf("ignored %d, refs %v", b.Ignored, b.Refs())
	}
	if p := b.Lookup(identity.Ref{Path: "example.org/M", Version: "v1.0.0"}); p.Zip != nil {
		t.Error("lookup ignores case")
	}
}

func TestParseRejectsMalformedLines(t *testing.T) {
	for _, bad := range []string{"example.org/m v1.0.0", "example.org/m v1.0.0 h1:short", "a b c d", "example.org/m v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB="} {
		if _, err := Parse([]byte(bad + "\n")); !errors.Is(err, ErrMalformed) {
			t.Errorf("Parse(%q) = %v", bad, err)
		}
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		pins []string
		want Verdict
	}{{nil, NoBaseline}, {[]string{"h2:other"}, NoBaseline}, {[]string{h1a}, Match}, {[]string{h1b}, Mismatch}, {[]string{h1a, h1b}, Mismatch}, {[]string{"h2:other", h1a}, Match}} {
		if got, _ := Compare(c.pins, h1a); got != c.want {
			t.Errorf("Compare(%v) = %s, want %s", c.pins, got, c.want)
		}
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "go.sum")
	if err := os.WriteFile(path, []byte("example.org/m v1.0.0 "+h1a+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := Load(path); err != nil || b.Digest == "" {
		t.Errorf("%+v %v", b, err)
	}
	if _, err := Load(path + ".absent"); err == nil {
		t.Error("a missing file loads")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("example.org/m v1.0.0 " + h1a + "\n"))
	f.Add([]byte("example.org/m v1.0.0/go.mod " + h1a + "\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := Parse(data)
		if err != nil {
			return
		}
		for _, ref := range b.Refs() {
			if _, err := identity.New(ref.Path, ref.Version); err != nil {
				t.Fatalf("invalid identity %v", ref)
			}
		}
	})
}
