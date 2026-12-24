package license

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

const CandidateRulesVersion = "1"

type Role string

const (
	RoleLicense     Role = "license"
	RoleNotice      Role = "notice"
	RoleCopyright   Role = "copyright"
	RoleAttribution Role = "attribution"
	RolePatents     Role = "patents"
)

type rule struct {
	id   string
	role Role
	re   *regexp.Regexp
}

var rules = []rule{
	{"license-name", RoleLicense, regexp.MustCompile(`^(UN)?LICEN[CS]ES?([-_. ].*)?$`)},
	{"license-suffix", RoleLicense, regexp.MustCompile(`^(MIT|APACHE|BSD|ISC|[AL]?GPL|MPL|EPL|CC0?|ZLIB|BOOST|GO|GOLANG|PROJECT|ORIGINAL|UPSTREAM)[-_. 0-9A-Z]*[-_. ]LICEN[CS]ES?$`)},
	{"copying", RoleLicense, regexp.MustCompile(`^COPYING([-_. ].*)?$`)},
	{"notice", RoleNotice, regexp.MustCompile(`^NOTICES?([-_. ].*)?$`)},
	{"third-party", RoleNotice, regexp.MustCompile(`^THIRD[-_ ]?PARTY([-_. ].*)?$`)},
	{"copyright", RoleCopyright, regexp.MustCompile(`^COPYRIGHTS?([-_. ].*)?$`)},
	{"attribution", RoleAttribution, regexp.MustCompile(`^(AUTHORS|CONTRIBUTORS|CREDITS|ATTRIBUTIONS?|ACKNOWLEDGE?MENTS?)$`)},
	{"patents", RolePatents, regexp.MustCompile(`^PATENTS?$`)},
}

var capitalSuffix = rule{"license-suffix", RoleLicense, regexp.MustCompile(`^.+[-_. ](LICEN[CS]ES?|COPYING)$`)}

var documentExtensions = map[string]bool{
	".md": true, ".markdown": true, ".txt": true, ".rst": true, ".html": true, ".htm": true, ".adoc": true, ".asciidoc": true,
}

var sourceExtensions = map[string]bool{
	".go": true, ".c": true, ".h": true, ".cc": true, ".cpp": true, ".cxx": true, ".hpp": true, ".m": true, ".s": true, ".asm": true,
	".py": true, ".rb": true, ".js": true, ".mjs": true, ".cjs": true, ".jsx": true, ".ts": true, ".tsx": true, ".java": true,
	".kt": true, ".rs": true, ".swift": true, ".sh": true, ".bash": true, ".ps1": true, ".bat": true, ".pl": true, ".php": true,
	".json": true, ".yaml": true, ".yml": true, ".toml": true, ".xml": true, ".css": true, ".mod": true, ".sum": true,
	".tmpl": true, ".tpl": true, ".png": true, ".svg": true, ".jpg": true, ".gif": true, ".pdf": true, ".zip": true, ".gz": true,
	".proto": true, ".sql": true, ".lock": true, ".golden": true, ".csv": true, ".lre": true,
}

type Candidate struct {
	Path string
	Role Role
	Rule string
}

func Classify(rel string) (Candidate, bool) {
	base := path.Base(rel)
	ext := strings.ToLower(path.Ext(base))
	if sourceExtensions[ext] {
		return Candidate{}, false
	}
	stem := base
	if documentExtensions[ext] {
		stem = base[:len(base)-len(ext)]
	}
	upper := strings.ToUpper(stem)
	for _, r := range rules {
		if r.re.MatchString(upper) {
			return Candidate{Path: rel, Role: r.role, Rule: r.id}, true
		}
	}
	if capitalSuffix.re.MatchString(stem) {
		return Candidate{Path: rel, Role: capitalSuffix.role, Rule: capitalSuffix.id}, true
	}
	if path.Base(path.Dir(rel)) == "LICENSES" {
		return Candidate{Path: rel, Role: RoleLicense, Rule: "licenses-directory"}, true
	}
	return Candidate{}, false
}

func SortCandidates(list []Candidate) {
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i].Path, list[j].Path
		da, db := strings.Count(a, "/"), strings.Count(b, "/")
		if (da == 0) != (db == 0) {
			return da == 0
		}
		return a < b
	})
}

func IsHeaderSource(rel string) bool {
	return strings.EqualFold(path.Ext(rel), ".go")
}
