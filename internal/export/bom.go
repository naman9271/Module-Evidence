package export

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/license"
	"github.com/naman9271/Module-Evidence/internal/version"
)

const (
	FormatCycloneDX = "CycloneDX"
	FormatSPDX      = "SPDX"
)

var (
	ErrUnsupportedBOM = errors.New("unsupported BOM")
	ErrSignedBOM      = errors.New("BOM is signed; writing evidence into it would break the signature")
)

const caseConflict = "component name and package url differ in letter case; Go module paths are case sensitive"

type component struct {
	node      *jsonx.Value
	reference string
	name      string
	version   string
	purl      string
	declared  []string
}

type BOM struct {
	doc        *jsonx.Value
	raw        []byte
	info       evidence.SidecarBOM
	components []component
}

type Report struct {
	Digest string
	Report *evidence.Report
}

func ReadBOM(data []byte) (*BOM, error) {
	doc, err := jsonx.Parse(data, jsonx.Limits{MaxBytes: 256 << 20, MaxDepth: 128})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsupportedBOM, err)
	}
	b := &BOM{doc: doc, raw: data, info: evidence.SidecarBOM{Digest: jsonx.Digest(data)}}
	switch {
	case doc.GetString("bomFormat") == FormatCycloneDX:
		b.info.Format, b.info.SpecVersion, b.info.SerialNumber = FormatCycloneDX, doc.GetString("specVersion"), doc.GetString("serialNumber")
		b.cyclonedxComponents(doc.Get("components"))
	case strings.HasPrefix(doc.GetString("spdxVersion"), "SPDX-2."):
		b.info.Format, b.info.SpecVersion, b.info.SerialNumber = FormatSPDX, doc.GetString("spdxVersion"), doc.GetString("documentNamespace")
		b.spdxPackages(doc.Get("packages"))
	default:
		return nil, fmt.Errorf("%w: expected CycloneDX JSON or SPDX 2.x JSON", ErrUnsupportedBOM)
	}
	if b.info.SpecVersion == "" {
		return nil, fmt.Errorf("%w: missing specification version", ErrUnsupportedBOM)
	}
	return b, nil
}

func (b *BOM) cyclonedxComponents(list *jsonx.Value) {
	if list == nil {
		return
	}
	for i, c := range list.Items {
		item := component{node: c, reference: c.GetString("bom-ref"), name: c.GetString("name"), version: c.GetString("version"), purl: c.GetString("purl")}
		if item.reference == "" {
			item.reference = fmt.Sprintf("component[%d] %s", i, item.name)
		}
		if group := c.GetString("group"); group != "" {
			item.name = group + "/" + item.name
		}
		if licenses := c.Get("licenses"); licenses != nil {
			for _, l := range licenses.Items {
				item.declared = append(item.declared, licenseText(l))
			}
		}
		b.components = append(b.components, item)
		b.cyclonedxComponents(c.Get("components"))
	}
}

func licenseText(l *jsonx.Value) string {
	if e := l.GetString("expression"); e != "" {
		return e
	}
	inner := l.Get("license")
	if id := inner.GetString("id"); id != "" {
		return id
	}
	if name := inner.GetString("name"); name != "" {
		return name
	}
	return "(unnamed)"
}

func (b *BOM) spdxPackages(list *jsonx.Value) {
	if list == nil {
		return
	}
	for i, p := range list.Items {
		item := component{node: p, reference: p.GetString("SPDXID"), name: p.GetString("name"), version: p.GetString("versionInfo")}
		if item.reference == "" {
			item.reference = fmt.Sprintf("package[%d] %s", i, item.name)
		}
		if refs := p.Get("externalRefs"); refs != nil {
			for _, r := range refs.Items {
				if r.GetString("referenceType") == "purl" {
					item.purl = r.GetString("referenceLocator")
				}
			}
		}
		if d := p.GetString("licenseDeclared"); d != "" && d != evidence.NoAssertion && d != "NONE" {
			item.declared = []string{d}
		}
		b.components = append(b.components, item)
	}
}

type matcher struct {
	exact  map[identity.Ref]*Report
	folded map[string][]*Report
	used   map[*Report]bool
}

func newMatcher(reports []Report) *matcher {
	m := &matcher{exact: make(map[identity.Ref]*Report), folded: make(map[string][]*Report), used: make(map[*Report]bool)}
	for i := range reports {
		r := &reports[i]
		m.exact[identity.Ref{Path: r.Report.Module.Path, Version: r.Report.Module.Version}] = r
		k := strings.ToLower(r.Report.Module.Path)
		m.folded[k] = append(m.folded[k], r)
	}
	return m
}

func (m *matcher) find(c component) (r *Report, basis, reason string) {
	if c.purl == "" {
		return nil, "", "component has no package url"
	}
	if !strings.HasPrefix(strings.ToLower(c.purl), "pkg:golang/") {
		return nil, "", "not a Go component"
	}
	p, err := identity.ParsePURL(c.purl)
	if err != nil {
		return nil, "", "package url cannot be parsed"
	}
	if p.Subpath != "" {
		return nil, "", "package url names a package inside a module, not the module"
	}
	if c.version != "" && p.Version != "" && c.version != p.Version {
		return nil, "", "component version and package url version disagree"
	}
	path, basis := p.Path, "purl"
	if c.name != p.Path && strings.EqualFold(c.name, p.Path) {
		switch {
		case p.Path == strings.ToLower(p.Path):
			path, basis = c.name, "name_and_version"
		case c.name != strings.ToLower(c.name):
			return nil, "", caseConflict
		}
	} else if n := len(p.Path) - len(c.name); n > 0 && p.Path[n-1] == '/' && p.Path[n:] != c.name && strings.EqualFold(p.Path[n:], c.name) {
		return nil, "", caseConflict
	}
	if r := m.exact[identity.Ref{Path: path, Version: p.Version}]; r != nil {
		return r, basis, ""
	}
	for _, candidate := range m.folded[strings.ToLower(p.Path)] {
		if candidate.Report.Module.Version == p.Version {
			return nil, "", "matches only when letter case is ignored; Go module paths are case sensitive"
		}
	}
	if len(m.folded[strings.ToLower(p.Path)]) > 0 {
		return nil, "", "evidence exists only for other versions of this module"
	}
	return nil, "", "no evidence was supplied for this module"
}

func detectedLicenses(r *evidence.Report) []string {
	var out []string
	for _, c := range r.Claims {
		if c.Predicate == evidence.PredicateLicenseDetected && c.Value.Determination == string(license.Detected) {
			out = append(out, c.Value.SPDXCandidates...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (b *BOM) Sidecar(reports []Report) *evidence.Sidecar {
	s := &evidence.Sidecar{
		SchemaVersion: evidence.SchemaVersion, Kind: evidence.KindSidecar, ToolVersion: version.Tool, BOM: b.info,
		Components: []evidence.SidecarComponent{}, UnmatchedComponents: []evidence.UnmatchedComponent{}, UnmatchedReports: []string{},
	}
	m := newMatcher(reports)
	for _, c := range b.components {
		r, basis, reason := m.find(c)
		if r == nil {
			s.UnmatchedComponents = append(s.UnmatchedComponents, evidence.UnmatchedComponent{Reference: c.reference, PURL: c.purl, Reason: reason})
			continue
		}
		m.used[r] = true
		s.Components = append(s.Components, sidecarComponent(c, r, basis))
	}
	for i := range reports {
		if !m.used[m.exact[identity.Ref{Path: reports[i].Report.Module.Path, Version: reports[i].Report.Module.Version}]] {
			s.UnmatchedReports = append(s.UnmatchedReports, reports[i].Report.Module.String())
		}
	}
	slices.Sort(s.UnmatchedReports)
	return s
}

func sidecarComponent(c component, r *Report, basis string) evidence.SidecarComponent {
	out := evidence.SidecarComponent{
		Reference: c.reference, PURL: c.purl, MatchBasis: basis, Module: r.Report.Module, ReportDigest: r.Digest,
		SemanticDigest: r.Report.SemanticDigest, Completion: r.Report.Run.Completion, Assurance: r.Report.Assurance,
		Claims: r.Report.Claims, Comparisons: r.Report.Comparisons, DeclaredLicenses: c.declared, Limitations: r.Report.Limitations,
	}
	detected := detectedLicenses(r.Report)
	declared := slices.Clone(c.declared)
	slices.Sort(declared)
	if len(declared) > 0 && len(detected) > 0 && !slices.Equal(slices.Compact(declared), detected) {
		out.FieldConflicts = append(out.FieldConflicts, fmt.Sprintf(
			"licenses: the BOM states %s; files in the module zip were detected as %s. The BOM field was left unchanged.", strings.Join(declared, ", "), strings.Join(detected, ", ")))
	}
	return out
}
