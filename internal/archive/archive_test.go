package archive_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/module"

	"github.com/naman9271/Module-Evidence/internal/archive"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/testkit"
)

var (
	mod    = module.Version{Path: "example.test/m", Version: "v1.0.0"}
	limits = archive.Limits{MaxCompressed: 1 << 20, MaxUncompressed: 1 << 20, MaxEntries: 100, MaxCaptured: 1 << 20}
)

func write(t testing.TB, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "m.zip")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func read(t testing.TB, data []byte, l archive.Limits) (*archive.Contents, error) {
	t.Helper()
	return archive.Read(t.Context(), write(t, data), mod, l, func(names []string) map[string]archive.Want {
		out := map[string]archive.Want{}
		for _, n := range names {
			out[n] = archive.Want{Bytes: 1 << 16}
		}
		return out
	})
}

func TestT08SameContentDifferentEncoding(t *testing.T) {
	files := map[string]string{"go.mod": "module example.test/m\n", "LICENSE": strings.Repeat("text ", 500), "a/b.go": "package b\n"}
	first := testkit.Entries(mod.Path, mod.Version, files)
	second := testkit.Entries(mod.Path, mod.Version, files)
	second[0], second[2] = second[2], second[0]
	for i := range second {
		second[i].Store = true
		second[i].Time = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	x, y := testkit.RawZip(first), testkit.RawZip(second)
	if jsonx.Digest(x) == jsonx.Digest(y) {
		t.Fatal("the archives are identical, the test proves nothing")
	}
	a, err := read(t, x, limits)
	if err != nil {
		t.Fatal(err)
	}
	b, err := read(t, y, limits)
	if err != nil {
		t.Fatal(err)
	}
	if a.H1 != b.H1 || a.H1 == "" {
		t.Errorf("h1 differs: %s %s", a.H1, b.H1)
	}
	want, err := testkit.HashZip(x)
	if err != nil || want != a.H1 {
		t.Errorf("h1 = %s, dirhash.HashZip = %s, %v", a.H1, want, err)
	}
}

func TestT09ChangedContent(t *testing.T) {
	a, err := read(t, testkit.ModuleZip(mod.Path, mod.Version, map[string]string{"a.go": "package a\n"}), limits)
	if err != nil {
		t.Fatal(err)
	}
	b, err := read(t, testkit.ModuleZip(mod.Path, mod.Version, map[string]string{"a.go": "package a \n"}), limits)
	if err != nil {
		t.Fatal(err)
	}
	if a.H1 == b.H1 {
		t.Error("changed content has the same h1")
	}
}

func TestT10ModHashMatchesPublishedValue(t *testing.T) {
	got, err := archive.ModHash([]byte("module golang.org/x/mod\n\ngo 1.22.0\n\nrequire golang.org/x/tools v0.13.0 // tagx:ignore\n"))
	if want := "h1:6SkKJ3Xj0I0BrPOZoBy3bdMptDDU9oJrpohJ3eWZ1fY="; err != nil || got != want {
		t.Errorf("ModHash = %s, %v; golang.org/x/mod v0.22.0 is published as %s", got, err, want)
	}
}

func TestCapturedFiles(t *testing.T) {
	data := testkit.ModuleZip(mod.Path, mod.Version, map[string]string{"LICENSE": strings.Repeat("a", 100), "b.go": "// marker\n"})
	c, err := archive.Read(t.Context(), write(t, data), mod, limits, func(names []string) map[string]archive.Want {
		if len(names) != 2 || names[0] != "LICENSE" {
			t.Errorf("names = %v", names)
		}
		return map[string]archive.Want{"LICENSE": {Bytes: 10}, "b.go": {Bytes: 64, Marker: []byte("absent")}}
	})
	if err != nil {
		t.Fatal(err)
	}
	f := c.Captured["LICENSE"]
	if f == nil || !f.Capped || f.Size != 100 || f.SHA256 != jsonx.Digest([]byte(strings.Repeat("a", 100))) {
		t.Errorf("%+v", f)
	}
	if c.Captured["b.go"] != nil {
		t.Error("a file without the marker was kept")
	}
	if c.Files != 2 || c.Uncompressed != 110 {
		t.Errorf("%+v", c)
	}
}

func TestT19Limits(t *testing.T) {
	data := testkit.ModuleZip(mod.Path, mod.Version, map[string]string{"a.txt": strings.Repeat("a", 5000), "b.txt": strings.Repeat("b", 5000)})
	for name, l := range map[string]archive.Limits{
		"compressed":   {MaxCompressed: 10, MaxUncompressed: 1 << 20, MaxEntries: 10, MaxCaptured: 1 << 20},
		"uncompressed": {MaxCompressed: 1 << 20, MaxUncompressed: 9999, MaxEntries: 10, MaxCaptured: 1 << 20},
		"entries":      {MaxCompressed: 1 << 20, MaxUncompressed: 1 << 20, MaxEntries: 1, MaxCaptured: 1 << 20},
	} {
		if _, err := read(t, data, l); !errors.Is(err, archive.ErrLimit) {
			t.Errorf("%s: %v, want ErrLimit", name, err)
		}
	}
	exact := archive.Limits{MaxCompressed: int64(len(data)), MaxUncompressed: 10000, MaxEntries: 2, MaxCaptured: 1 << 20}
	if _, err := read(t, data, exact); err != nil {
		t.Errorf("limits are inclusive, got %v", err)
	}
}

func TestT19UnderstatedSizeInHeader(t *testing.T) {
	data := testkit.ModuleZip(mod.Path, mod.Version, map[string]string{"bomb.txt": strings.Repeat("0", 500_000)})
	at := bytes.LastIndex(data, []byte("PK\x01\x02"))
	binary.LittleEndian.PutUint32(data[at+24:], 10)
	c, err := read(t, data, archive.Limits{MaxCompressed: 1 << 20, MaxUncompressed: 1000, MaxEntries: 10, MaxCaptured: 1 << 20})
	if err == nil {
		t.Fatalf("an entry that lies about its size was accepted: %+v", c)
	}
	if !errors.Is(err, archive.ErrInvalid) && !errors.Is(err, archive.ErrLimit) {
		t.Errorf("unexpected error %v", err)
	}
}

func TestT24Canceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	data := testkit.ModuleZip(mod.Path, mod.Version, map[string]string{"a.txt": strings.Repeat("a", 5000)})
	_, err := archive.Read(ctx, write(t, data), mod, limits, func([]string) map[string]archive.Want { return nil })
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v", err)
	}
}

func FuzzT20Read(f *testing.F) {
	good := testkit.ModuleZip(mod.Path, mod.Version, map[string]string{"go.mod": "module example.test/m\n", "LICENSE": "x"})
	f.Add(good)
	f.Add(good[:len(good)/2])
	f.Add([]byte("PK\x05\x06"))
	f.Add(testkit.RawZip([]testkit.Entry{{Name: "../x", Data: []byte("x")}}))
	small := archive.Limits{MaxCompressed: 1 << 16, MaxUncompressed: 1 << 16, MaxEntries: 32, MaxCaptured: 1 << 12}
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := read(t, data, small)
		if err != nil {
			if !errors.Is(err, archive.ErrInvalid) && !errors.Is(err, archive.ErrLimit) {
				t.Fatalf("untyped error %v", err)
			}
			return
		}
		for _, n := range c.Names {
			if !filepath.IsLocal(n) {
				t.Fatalf("unsafe name %q", n)
			}
		}
		if h, err := testkit.HashZip(data); err != nil || h != c.H1 {
			t.Fatalf("h1 = %s, dirhash says %s, %v", c.H1, h, err)
		}
	})
}
