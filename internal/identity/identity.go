package identity

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

const Ecosystem = "go"

var ErrInvalid = errors.New("invalid module identity")

type Ref struct {
	Path    string
	Version string
}

func (r Ref) String() string {
	return r.Path + "@" + r.Version
}

func (r Ref) Module() module.Version {
	return module.Version{Path: r.Path, Version: r.Version}
}

func Parse(s string) (Ref, error) {
	path, version, ok := strings.Cut(s, "@")
	if !ok || path == "" || version == "" {
		return Ref{}, fmt.Errorf("%w: %q must have the form module/path@vX.Y.Z", ErrInvalid, s)
	}
	return New(path, version)
}

func New(path, version string) (Ref, error) {
	if err := module.CheckPath(path); err != nil {
		return Ref{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if !semver.IsValid(version) {
		return Ref{}, fmt.Errorf("%w: %q is not an exact version; branch names, latest and other queries are not accepted; go list -m prints the exact version for a query", ErrInvalid, version)
	}
	if canonical := module.CanonicalVersion(version); canonical != version {
		return Ref{}, fmt.Errorf("%w: version %q is not canonical (canonical form %q)", ErrInvalid, version, canonical)
	}
	if err := module.Check(path, version); err != nil {
		return Ref{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if semver.Build(version) == "+incompatible" {
		_, major, _ := module.SplitPathVersion(path)
		if major != "" || semver.Compare(version, "v2.0.0-0") < 0 {
			return Ref{}, fmt.Errorf("%w: +incompatible is only allowed for v2 or later of a module without a major version suffix", ErrInvalid)
		}
	}
	return Ref{Path: path, Version: version}, nil
}

func (r Ref) Escaped() (path, version string, err error) {
	path, err = module.EscapePath(r.Path)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	version, err = module.EscapeVersion(r.Version)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return path, version, nil
}

func (r Ref) PURL() (string, error) {
	namespace, name := "", r.Path
	if i := strings.LastIndex(r.Path, "/"); i >= 0 {
		namespace, name = r.Path[:i], r.Path[i+1:]
	}
	p := packageurl.NewPackageURL(packageurl.TypeGolang, namespace, name, r.Version, nil, "")
	if err := p.Normalize(); err != nil {
		return "", fmt.Errorf("building package url for %s: %w", r, err)
	}
	return p.ToString(), nil
}

type PURL struct {
	Path    string
	Version string
	Subpath string
}

func ParsePURL(s string) (PURL, error) {
	parsed, err := packageurl.FromString(s)
	if err != nil {
		return PURL{}, err
	}
	if parsed.Type != packageurl.TypeGolang {
		return PURL{}, fmt.Errorf("package url type %q is not golang", parsed.Type)
	}
	rest := s[strings.Index(s, ":")+1:]
	rest = strings.TrimLeft(rest, "/")
	rest = rest[strings.Index(rest, "/")+1:]
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	version := ""
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest, version = rest[:i], rest[i+1:]
	}
	path, err := url.PathUnescape(strings.Trim(rest, "/"))
	if err != nil {
		return PURL{}, err
	}
	version, err = url.PathUnescape(version)
	if err != nil {
		return PURL{}, err
	}
	return PURL{Path: path, Version: version, Subpath: parsed.Subpath}, nil
}
