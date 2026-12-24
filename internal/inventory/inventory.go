package inventory

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/integrity/gosum"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/version"
)

const (
	maxBytes   = 256 << 20
	maxModules = 100_000

	sourceName = "go list -m -json all (supplied by the user, not verified)"
)

var ErrInvalid = errors.New("invalid module inventory input")

type Options struct {
	Scope     string
	GoVersion string
	Baseline  *gosum.Baseline
	Now       time.Time
}

type listed struct {
	Path     string
	Version  string
	Main     bool
	Indirect bool
	Replace  *listed
	Error    *struct{ Err string }
}

func Read(r io.Reader, opts Options) (*evidence.Inventory, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrInvalid, maxBytes)
	}
	inv := &evidence.Inventory{
		SchemaVersion: evidence.SchemaVersion, Kind: evidence.KindInventory, ToolVersion: version.Tool,
		CollectedAt: opts.Now.UTC(), Source: sourceName, SourceDigest: jsonx.Digest(data),
		Scope: opts.Scope, GoVersion: opts.GoVersion, Modules: []evidence.InventoryModule{},
		Limitations: []string{"module_list_is_not_a_package_or_binary_inventory", "source_list_is_trusted_as_supplied"},
	}
	mains := 0
	seen := make(map[string]bool)
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		if _, err := jsonx.Parse(raw, jsonx.DefaultLimits); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		var m listed
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("%w: expected a stream of module objects: %v", ErrInvalid, err)
		}
		if m.Path == "" {
			return nil, fmt.Errorf("%w: an entry has no module path", ErrInvalid)
		}
		if seen[m.Path] {
			return nil, fmt.Errorf("%w: %s is listed twice; the input is not one build list", ErrInvalid, m.Path)
		}
		seen[m.Path] = true
		if m.Main {
			mains++
		}
		if len(inv.Modules) == maxModules {
			return nil, fmt.Errorf("%w: more than %d modules", ErrInvalid, maxModules)
		}
		inv.Modules = append(inv.Modules, entry(m, opts))
	}
	if len(inv.Modules) == 0 {
		return nil, fmt.Errorf("%w: no modules found", ErrInvalid)
	}
	finish(inv, mains, opts)
	return inv, nil
}

func entry(m listed, opts Options) evidence.InventoryModule {
	out := evidence.InventoryModule{
		RequestedPath: m.Path, RequestedVersion: m.Version, Replacement: evidence.ReplacementNone, Main: m.Main, Indirect: m.Indirect,
	}
	effective := identity.Ref{Path: m.Path, Version: m.Version}
	if m.Replace != nil {
		if m.Replace.Version == "" {
			out.Replacement = evidence.ReplacementLocal
			out.Reason = "replaced by a local directory; no public version describes the code in use (path withheld)"
			return out
		}
		out.Replacement = evidence.ReplacementModule
		effective = identity.Ref{Path: m.Replace.Path, Version: m.Replace.Version}
	}
	switch {
	case m.Main:
		out.Reason = "main module; it has no published version in this build"
		return out
	case m.Error != nil:
		out.Reason = "the go command reported an error for this module"
		return out
	case effective.Version == "":
		out.Reason = "the input gives no version"
		return out
	}
	if _, err := identity.New(effective.Path, effective.Version); err != nil {
		out.Reason = err.Error()
		return out
	}
	out.EffectivePath, out.EffectiveVersion = effective.Path, effective.Version
	if opts.Scope == "vendor" {
		out.Reason = "vendor mode; the vendored files were not examined and may differ from the published module"
		return out
	}
	out.Collectable = true
	if opts.Baseline != nil {
		pins := opts.Baseline.Lookup(effective)
		out.ZipPins, out.ModPins = pins.Zip, pins.Mod
	}
	return out
}

func finish(inv *evidence.Inventory, mains int, opts Options) {
	if inv.Scope == "" {
		inv.Scope = "module"
		if mains > 1 {
			inv.Scope = "workspace"
		}
		if mains == 0 {
			inv.Scope = "unknown"
			inv.Limitations = append(inv.Limitations, "no_main_module_in_input")
		}
	}
	if inv.Scope == "workspace" {
		inv.Limitations = append(inv.Limitations, "workspace_selection_may_differ_from_each_module_alone")
	}
	inv.Complete = true
	used := make(map[identity.Ref]bool)
	for _, m := range inv.Modules {
		if !m.Collectable && !m.Main {
			inv.Complete = false
		}
		used[identity.Ref{Path: m.EffectivePath, Version: m.EffectiveVersion}] = true
	}
	if !inv.Complete {
		inv.Limitations = append(inv.Limitations, "some_modules_cannot_be_collected")
	}
	if opts.Baseline != nil {
		inv.BaselineDigest = opts.Baseline.Digest
		if opts.Baseline.Ignored > 0 {
			inv.Limitations = append(inv.Limitations, "some_baseline_lines_were_not_usable")
		}
		for _, ref := range opts.Baseline.Refs() {
			if !used[ref] {
				inv.UnusedPins++
			}
		}
	}
	slices.SortFunc(inv.Modules, func(a, b evidence.InventoryModule) int { return strings.Compare(a.RequestedPath, b.RequestedPath) })
	slices.Sort(inv.Limitations)
}
