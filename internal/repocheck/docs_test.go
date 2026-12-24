package repocheck

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/internal/cli"
	"github.com/naman9271/Module-Evidence/internal/dataset"
	"github.com/naman9271/Module-Evidence/schema"
)

func block(t *testing.T, path, language, contains string) string {
	t.Helper()
	fence := regexp.MustCompile("(?s)```" + language + "\n(.*?)```")
	for _, m := range fence.FindAllStringSubmatch(read(t, path), -1) {
		if strings.Contains(m[1], contains) {
			return m[1]
		}
	}
	t.Fatalf("%s has no %s block with %q", path, language, contains)
	return ""
}

func section(text, heading string) string {
	_, after, ok := strings.Cut(text, "\n## "+heading+"\n")
	if !ok {
		return ""
	}
	body, _, _ := strings.Cut(after, "\n## ")
	return body
}

func TestCommandPageListsEveryFlag(t *testing.T) {
	page := read(t, "docs/cli.md")
	shared := section(page, "Flags shared by several commands")
	line := regexp.MustCompile(`(?m)^  -([a-z-]+)`)
	documented := regexp.MustCompile("--([a-z][a-z-]*)")
	used := make(map[string]bool)
	for heading, commands := range map[string][][]string{
		"inspect":                         {{"inspect"}},
		"verify":                          {{"verify"}},
		"inventory":                       {{"inventory"}},
		"collect":                         {{"collect"}},
		"diff":                            {{"diff"}},
		"policy check":                    {{"policy", "check"}},
		"enrich":                          {{"enrich"}},
		"dataset build, dataset validate": {{"dataset", "build"}, {"dataset", "validate"}},
		"cache status, gc, pin, unpin":    {{"cache", "status"}, {"cache", "gc"}, {"cache", "pin"}, {"cache", "unpin"}},
		"schema":                          {{"schema"}},
		"version":                         {{"version"}},
	} {
		own := section(page, heading)
		if own == "" {
			t.Errorf("docs/cli.md has no section %q", heading)
		}
		for _, command := range commands {
			var out bytes.Buffer
			app := &cli.App{Stdout: &out, Stderr: &out, Getenv: func(string) string { return "" }, Now: time.Now}
			if code := app.Run(t.Context(), append(command, "-h")); code != cli.ExitOK {
				t.Fatalf("%v -h: exit %d: %s", command, code, out.String())
			}
			for _, m := range line.FindAllStringSubmatch(out.String(), -1) {
				used[m[1]] = true
				if !strings.Contains(own, "--"+m[1]) && !strings.Contains(shared, "`--"+m[1]) {
					t.Errorf("%v: --%s is not described", command, m[1])
				}
			}
		}
	}
	for _, m := range documented.FindAllStringSubmatch(page, -1) {
		if !used[m[1]] {
			t.Errorf("docs/cli.md describes --%s, which no command has", m[1])
		}
	}
}

func TestLimitationPageListsEveryCode(t *testing.T) {
	page := read(t, "docs/limitations.md")
	appended := regexp.MustCompile(`(?:[lL]imitations|limits|incomplete) = append\([^"\n]*"([a-z_]+)"\)`)
	literal := regexp.MustCompile(`Limitations: *\[\]string\{([^}]*)\}`)
	name := regexp.MustCompile(`"([a-z_]+)"`)
	var codes []string
	for _, path := range files(t, func(p string) bool { return strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") }) {
		text := read(t, path)
		for _, m := range appended.FindAllStringSubmatch(text, -1) {
			codes = append(codes, m[1])
		}
		for _, m := range literal.FindAllStringSubmatch(text, -1) {
			for _, n := range name.FindAllStringSubmatch(m[1], -1) {
				codes = append(codes, n[1])
			}
		}
	}
	if len(codes) < 20 {
		t.Fatalf("only found %v", codes)
	}
	for _, code := range codes {
		if !strings.Contains(page, "`"+code+"`") {
			t.Errorf("docs/limitations.md does not explain %s", code)
		}
	}
}

func TestDocumentedDefaultsAreTheDefaults(t *testing.T) {
	got, err := config.Parse([]byte(block(t, "docs/configuration.md", "yaml", "name: default-v1")))
	if err != nil {
		t.Fatal(err)
	}
	want, err := config.Default().Digest()
	if err != nil {
		t.Fatal(err)
	}
	if digest, err := got.Digest(); err != nil || digest != want {
		t.Errorf("the documented defaults differ from config.Default: %+v", got)
	}
}

func TestDocumentedExceptionsAreValid(t *testing.T) {
	text := "version: 1\nname: example\n" + block(t, "docs/configuration.md", "yaml", "owner: legal-review")
	text = strings.Replace(text, "<finding ID from policy check>", strings.Repeat("a", 64), 1)
	cfg, err := config.Parse([]byte(text))
	if err != nil || len(cfg.Exceptions) != 2 {
		t.Errorf("%v, %d exceptions", err, len(cfg.Exceptions))
	}
}

func TestDocumentedAssertionsAreValid(t *testing.T) {
	if err := schema.Validate("assertions", []byte(block(t, "docs/licence-evidence.md", "json", `"assertions"`))); err != nil {
		t.Error(err)
	}
}

func TestTraceabilityIsCompleteAndTrue(t *testing.T) {
	page := read(t, "docs/traceability.md")
	want := make([]string, 0, 126)
	for _, s := range []struct {
		format string
		n      int
	}{{"FR-%02d", 40}, {"D%02d", 30}, {"T%02d", 56}} {
		for n := 1; n <= s.n; n++ {
			want = append(want, fmt.Sprintf(s.format, n))
		}
	}
	for _, id := range want {
		if strings.Count(page, "\n| "+id+" |") != 1 {
			t.Errorf("%s does not have exactly one row", id)
		}
	}
	functions := make(map[string]bool)
	declared := regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)\w+)\(`)
	for _, f := range files(t, func(p string) bool { return strings.HasSuffix(p, "_test.go") }) {
		for _, m := range declared.FindAllStringSubmatch(read(t, f), -1) {
			functions[m[1]] = true
		}
	}
	for _, m := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(page, -1) {
		name, exists := m[1], true
		switch {
		case strings.HasPrefix(name, "Test"), strings.HasPrefix(name, "Fuzz"):
			exists = functions[name]
		case strings.HasSuffix(name, ".yaml") && name != ".yaml":
			_, err := os.Stat(filepath.Join(root, "testdata", "modules", name))
			exists = err == nil
		case strings.Contains(name, "/"):
			_, err := os.Stat(filepath.Join(root, name))
			exists = err == nil
		}
		if !exists {
			t.Errorf("docs/traceability.md names %s, which does not exist", name)
		}
	}
}

func TestDocumentationAnchors(t *testing.T) {
	heading := regexp.MustCompile(`(?m)^#+ (.+)$`)
	link := regexp.MustCompile(`\]\(([^)\s#]*)#([^)\s]+)\)`)
	drop := regexp.MustCompile(`[^\p{L}\p{N} _-]`)
	for _, path := range files(t, func(p string) bool { return strings.HasSuffix(p, ".md") && !strings.HasPrefix(p, "ModuleEvidence_") }) {
		for _, m := range link.FindAllStringSubmatch(read(t, path), -1) {
			if strings.Contains(m[1], "://") {
				continue
			}
			target := path
			if m[1] != "" {
				target = filepath.Join(filepath.Dir(path), m[1])
			}
			var anchors []string
			for _, h := range heading.FindAllStringSubmatch(read(t, target), -1) {
				anchors = append(anchors, strings.ReplaceAll(drop.ReplaceAllString(strings.ToLower(h[1]), ""), " ", "-"))
			}
			if !slices.Contains(anchors, m[2]) {
				t.Errorf("%s links to %s#%s, which has no such heading", path, target, m[2])
			}
		}
	}
}

func TestCommittedDatasetsAreValid(t *testing.T) {
	for name, records := range map[string]int{"reviewed": 40, "snapshot": 300} {
		dir := filepath.Join(root, "dataset", "v0.1.0", name)
		m, err := dataset.Validate(dir)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if m.Counts.Attempted != records {
			t.Errorf("%s: %d records", name, m.Counts.Attempted)
		}
		corpus, err := os.ReadFile(filepath.Join(root, "corpus", "manifests", name+"-v0.1.0.json"))
		if err != nil {
			t.Fatal(err)
		}
		published, err := os.ReadFile(filepath.Join(dir, "corpus.json"))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(corpus, published) {
			t.Errorf("%s: the published corpus differs from the one in corpus/manifests", name)
		}
	}
}
