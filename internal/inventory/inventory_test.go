package inventory

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/integrity/gosum"
)

const h1 = "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func read(t *testing.T, text string, opts Options) *evidence.Inventory {
	t.Helper()
	opts.Now = time.Unix(0, 0)
	inv, err := Read(strings.NewReader(text), opts)
	if err != nil {
		t.Fatal(err)
	}
	data, err := evidence.Encode(inv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.DecodeInventory(data); err != nil {
		t.Fatalf("inventory does not match its schema: %v", err)
	}
	return inv
}

func find(t *testing.T, inv *evidence.Inventory, path string) evidence.InventoryModule {
	t.Helper()
	for _, m := range inv.Modules {
		if m.RequestedPath == path {
			return m
		}
	}
	t.Fatalf("%s is not listed", path)
	return evidence.InventoryModule{}
}

const mainModule = `{"Path":"example.org/app","Main":true,"Dir":"/home/someone/app","GoMod":"/home/someone/app/go.mod"}`

func TestT39UnusedGoSumLines(t *testing.T) {
	base, err := gosum.Parse([]byte("example.org/a v1.0.0 " + h1 + "\nexample.org/a v1.0.0/go.mod " + h1 + "\nexample.org/a v0.9.0/go.mod " + h1 + "\nexample.org/old v1.0.0 " + h1 + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	inv := read(t, mainModule+`{"Path":"example.org/a","Version":"v1.0.0","Indirect":true}`, Options{Baseline: base})
	if len(inv.Modules) != 2 || inv.UnusedPins != 2 || !inv.Complete || inv.Scope != "module" {
		t.Errorf("%+v", inv)
	}
	if a := find(t, inv, "example.org/a"); !a.Collectable || !a.Indirect || !slices.Equal(a.ZipPins, []string{h1}) {
		t.Errorf("%+v", a)
	}
	if m := find(t, inv, "example.org/app"); !m.Main || m.Collectable {
		t.Errorf("%+v", m)
	}
}

func TestT40RemoteReplacement(t *testing.T) {
	base, err := gosum.Parse([]byte("example.org/fork v1.2.0 " + h1 + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	inv := read(t, mainModule+`{"Path":"example.org/a","Version":"v1.0.0","Replace":{"Path":"example.org/fork","Version":"v1.2.0"}}`, Options{Baseline: base})
	a := find(t, inv, "example.org/a")
	if a.RequestedVersion != "v1.0.0" || a.EffectivePath != "example.org/fork" || a.EffectiveVersion != "v1.2.0" || a.Replacement != evidence.ReplacementModule || !slices.Equal(a.ZipPins, []string{h1}) {
		t.Errorf("%+v", a)
	}
}

func TestT41LocalReplacementAndVendor(t *testing.T) {
	inv := read(t, mainModule+`{"Path":"example.org/a","Version":"v1.0.0","Replace":{"Path":"/home/someone/secret-project","Dir":"/home/someone/secret-project"}}`, Options{})
	a := find(t, inv, "example.org/a")
	if a.Collectable || a.Replacement != evidence.ReplacementLocal || a.EffectivePath != "" || inv.Complete {
		t.Errorf("%+v", a)
	}
	data, err := evidence.Encode(inv)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "someone") {
		t.Error("a local path is in the inventory")
	}
	vendored := read(t, mainModule+`{"Path":"example.org/a","Version":"v1.0.0"}`, Options{Scope: "vendor"})
	if a := find(t, vendored, "example.org/a"); a.Collectable || a.Reason == "" || vendored.Complete {
		t.Errorf("%+v", a)
	}
}

func TestT42Workspace(t *testing.T) {
	inv := read(t, mainModule+`{"Path":"example.org/lib","Main":true}{"Path":"example.org/a","Version":"v1.0.0"}`, Options{})
	if inv.Scope != "workspace" || !slices.Contains(inv.Limitations, "workspace_selection_may_differ_from_each_module_alone") {
		t.Errorf("%+v", inv)
	}
	if none := read(t, `{"Path":"example.org/a","Version":"v1.0.0"}`, Options{}); none.Scope != "unknown" {
		t.Errorf("scope = %s", none.Scope)
	}
}

func TestUncollectableModules(t *testing.T) {
	inv := read(t, mainModule+`{"Path":"example.org/a","Version":"v1.0.0","Error":{"Err":"/home/someone: boom"}}{"Path":"example.org/b"}{"Path":"example.org/c/v2","Version":"v1.0.0"}`, Options{})
	for _, p := range []string{"example.org/a", "example.org/b", "example.org/c/v2"} {
		if m := find(t, inv, p); m.Collectable || m.Reason == "" || strings.Contains(m.Reason, "someone") {
			t.Errorf("%+v", m)
		}
	}
	if inv.Complete {
		t.Error("inventory claims to be complete")
	}
}

func TestInvalidInput(t *testing.T) {
	for name, bad := range map[string]string{
		"empty": "", "text": "example.org/a v1.0.0", "array": "[]", "truncated": `{"Path":"example.org/a"`, "no path": `{"Version":"v1.0.0"}`,
		"listed twice": `{"Path":"example.org/a","Version":"v1.0.0"}{"Path":"example.org/a","Version":"v1.1.0"}`,
		"repeated key": `{"Path":"example.org/a","Path":"example.org/b","Version":"v1.0.0"}`,
	} {
		if _, err := Read(strings.NewReader(bad), Options{}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzRead(f *testing.F) {
	f.Add(mainModule + `{"Path":"example.org/a","Version":"v1.0.0","Replace":{"Path":"../a"}}`)
	f.Fuzz(func(t *testing.T, text string) {
		inv, err := Read(strings.NewReader(text), Options{Now: time.Unix(0, 0)})
		if err == nil && len(inv.Modules) == 0 {
			t.Fatal("empty inventory accepted")
		}
	})
}
