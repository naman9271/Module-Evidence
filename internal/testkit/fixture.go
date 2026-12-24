package testkit

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/internal/archive"
	"github.com/naman9271/Module-Evidence/internal/testkit/texts"
)

type FixtureFile struct {
	Name    string `yaml:"name"`
	Text    string `yaml:"text"`
	License string `yaml:"license"`
	Repeat  string `yaml:"repeat"`
	Count   int    `yaml:"count"`
	Random  int    `yaml:"random"`
	Mode    uint32 `yaml:"mode"`
}

type Expect struct {
	Error          string              `yaml:"error"`
	Requests       *int                `yaml:"requests"`
	Requested      []string            `yaml:"requested"`
	Completion     string              `yaml:"completion"`
	Causes         []string            `yaml:"causes"`
	Reason         string              `yaml:"reason"`
	Assurance      map[string]string   `yaml:"assurance"`
	Verification   map[string]string   `yaml:"verification"`
	Detected       map[string][]string `yaml:"detected"`
	Determination  map[string]string   `yaml:"determination"`
	Declared       []string            `yaml:"declared"`
	InvalidDecl    []string            `yaml:"invalid_declared"`
	Roles          map[string]string   `yaml:"roles"`
	Inheritance    map[string]string   `yaml:"inheritance"`
	Comparisons    []string            `yaml:"comparisons"`
	NotComparisons []string            `yaml:"not_comparisons"`
	Lifecycle      map[string]string   `yaml:"lifecycle"`
	Controlling    string              `yaml:"controlling"`
	ClaimsWithheld bool                `yaml:"claims_withheld"`
	NoExpression   bool                `yaml:"no_expression"`
}

type Fixture struct {
	Name    string        `yaml:"-"`
	About   string        `yaml:"about"`
	Covers  []string      `yaml:"covers"`
	Module  string        `yaml:"module"`
	Version string        `yaml:"version"`
	Files   []FixtureFile `yaml:"files"`
	Archive []FixtureFile `yaml:"archive"`
	Damage  string        `yaml:"damage"`
	Mod     string        `yaml:"mod"`
	Info    string        `yaml:"info"`
	DepsDev []string      `yaml:"depsdev"`
	Sources []string      `yaml:"sources"`
	Log     struct {
		Zip    string `yaml:"zip"`
		Mod    string `yaml:"mod"`
		Absent bool   `yaml:"absent"`
	} `yaml:"log"`
	GoSum struct {
		Zip string `yaml:"zip"`
		Mod string `yaml:"mod"`
	} `yaml:"go_sum"`
	Limits struct {
		MaxZipBytes          int64 `yaml:"max_zip_bytes"`
		MaxUncompressedBytes int64 `yaml:"max_uncompressed_bytes"`
		MaxZipEntries        int   `yaml:"max_zip_entries"`
	} `yaml:"limits"`
	License struct {
		MaxCandidates int   `yaml:"max_candidates"`
		MaxFileBytes  int64 `yaml:"max_file_bytes"`
	} `yaml:"license"`
	Later []struct {
		Version string `yaml:"version"`
		Mod     string `yaml:"mod"`
	} `yaml:"later"`
	Assertions string `yaml:"assertions"`
	Expect     Expect `yaml:"expect"`
}

func Fixtures(t testing.TB, dir string) []Fixture {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var out []Fixture
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		f := Fixture{Name: strings.TrimSuffix(filepath.Base(p), ".yaml")}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&f); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		out = append(out, f)
	}
	return out
}

func FixtureNamed(t testing.TB, dir, name string) Fixture {
	t.Helper()
	for _, f := range Fixtures(t, dir) {
		if f.Name == name {
			return f
		}
	}
	t.Fatalf("no fixture %s", name)
	return Fixture{}
}

func (f FixtureFile) content() []byte {
	switch {
	case f.Random > 0:
		data := make([]byte, f.Random)
		_, _ = rand.New(rand.NewSource(1)).Read(data)
		return data
	case f.Repeat != "":
		return bytes.Repeat([]byte(f.Repeat), f.Count)
	case f.License == "MIT":
		return []byte(texts.MIT("The Example Authors") + f.Text)
	case f.License != "":
		return []byte(texts.License(f.License) + f.Text)
	}
	return []byte(f.Text)
}

func (f Fixture) zip() []byte {
	var entries []Entry
	for _, file := range f.Files {
		entries = append(entries, Entry{Name: f.Module + "@" + f.Version + "/" + file.Name, Data: file.content()})
	}
	for _, file := range f.Archive {
		entries = append(entries, Entry{Name: file.Name, Data: file.content(), Mode: file.Mode})
	}
	data := RawZip(entries)
	switch f.Damage {
	case "truncate":
		return data[:len(data)/2]
	case "garbage":
		return []byte("this is not a zip file")
	case "entry":
		at := bytes.Index(data, []byte("LICENSE")) + 400
		for i := range 32 {
			data[at+i] ^= 0xff
		}
	}
	return data
}

func (f Fixture) Served() Module {
	m := Module{Path: f.Module, Version: f.Version, Files: map[string]string{}, Zip: f.zip(), Mod: f.Mod, Info: f.Info, LogZip: f.Log.Zip, LogMod: f.Log.Mod, NoLog: f.Log.Absent}
	for _, file := range f.Files {
		if file.Name == "go.mod" && m.Mod == "" {
			m.Mod = file.Text
		}
	}
	if m.Mod == "" {
		m.Mod = "module " + f.Module + "\n"
	}
	if f.DepsDev != nil {
		m.DepsDev = DepsDev(f.Module, f.Version, f.DepsDev...)
	}
	if f.Damage != "" && m.LogZip == "" {
		m.LogZip = "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	}
	return m
}

func (f Fixture) Serve(t testing.TB) *Server {
	t.Helper()
	s := New(t)
	if f.Expect.Error != "" {
		return s
	}
	s.Add(f.Served())
	for _, l := range f.Later {
		s.Add(Module{Path: f.Module, Version: l.Version, Files: map[string]string{"go.mod": l.Mod}})
	}
	return s
}

func (f Fixture) Config(s *Server) config.Config {
	c := s.Config()
	c.Sources.DepsDev = slices.Contains(f.Sources, "depsdev")
	c.Sources.Lifecycle = slices.Contains(f.Sources, "lifecycle")
	set := func(target *int64, v int64) {
		if v != 0 {
			*target = v
		}
	}
	set(&c.Limits.MaxZipBytes, f.Limits.MaxZipBytes)
	set(&c.Limits.MaxUncompressedBytes, f.Limits.MaxUncompressedBytes)
	set(&c.License.MaxFileBytes, f.License.MaxFileBytes)
	if f.Limits.MaxZipEntries != 0 {
		c.Limits.MaxZipEntries = f.Limits.MaxZipEntries
	}
	if f.License.MaxCandidates != 0 {
		c.License.MaxCandidates = f.License.MaxCandidates
	}
	return c
}

const wrongHash = "h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="

func (f Fixture) Pins(t testing.TB) (zip, mod []string) {
	t.Helper()
	m := f.Served()
	pin := func(mode string, hash func() (string, error)) []string {
		switch mode {
		case "":
			return nil
		case "wrong":
			return []string{wrongHash}
		}
		h, err := hash()
		if err != nil {
			t.Fatal(err)
		}
		return []string{h}
	}
	return pin(f.GoSum.Zip, func() (string, error) { return HashZip(m.Zip) }),
		pin(f.GoSum.Mod, func() (string, error) { return archive.ModHash([]byte(m.Mod)) })
}

func (f Fixture) GoSumText(t testing.TB) string {
	t.Helper()
	zip, mod := f.Pins(t)
	var b strings.Builder
	for _, h := range zip {
		fmt.Fprintf(&b, "%s %s %s\n", f.Module, f.Version, h)
	}
	for _, h := range mod {
		fmt.Fprintf(&b, "%s %s/go.mod %s\n", f.Module, f.Version, h)
	}
	return b.String()
}
