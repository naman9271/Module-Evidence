package repocheck

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/naman9271/Module-Evidence/internal/testkit"
	"github.com/naman9271/Module-Evidence/internal/testkit/capture"
)

const root = "../.."

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, path))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func files(t *testing.T, match func(string) bool) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() && (rel == ".git" || rel == "dist" || rel == ".claude") {
			return fs.SkipDir
		}
		if !d.IsDir() && match(rel) {
			out = append(out, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestEveryAcceptanceCaseHasATest(t *testing.T) {
	covered := make(map[string][]string)
	ids := regexp.MustCompile(`T\d{2}`)
	names := regexp.MustCompile(`(?m)^func (?:Test|Fuzz)((?:T\d{2})+)`)
	for _, f := range files(t, func(p string) bool { return strings.HasSuffix(p, "_test.go") }) {
		for _, m := range names.FindAllStringSubmatch(read(t, f), -1) {
			for _, id := range ids.FindAllString(m[1], -1) {
				covered[id] = append(covered[id], f)
			}
		}
	}
	for _, f := range testkit.Fixtures(t, capture.FixtureDir()) {
		for _, id := range f.Covers {
			covered[id] = append(covered[id], f.Name)
		}
	}
	for n := 1; n <= 56; n++ {
		if id := fmt.Sprintf("T%02d", n); len(covered[id]) == 0 {
			t.Errorf("no test or fixture covers %s", id)
		}
	}
	if n := len(testkit.Fixtures(t, capture.FixtureDir())); n < 35 {
		t.Errorf("%d fixtures, at least 35 are required", n)
	}
}

type workflow struct {
	On          any               `yaml:"on"`
	Permissions map[string]string `yaml:"permissions"`
	Jobs        map[string]struct {
		Permissions map[string]string `yaml:"permissions"`
		Timeout     int               `yaml:"timeout-minutes"`
		Steps       []struct {
			Uses string         `yaml:"uses"`
			Run  string         `yaml:"run"`
			With map[string]any `yaml:"with"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func triggers(w workflow) []string {
	var out []string
	switch v := w.On.(type) {
	case string:
		out = append(out, v)
	case []any:
		for _, x := range v {
			out = append(out, fmt.Sprint(x))
		}
	case map[string]any:
		for k := range v {
			out = append(out, k)
		}
	}
	return out
}

func TestT54WorkflowsAreSafeForUntrustedChanges(t *testing.T) {
	list := files(t, func(p string) bool {
		return strings.HasPrefix(p, ".github/workflows/") || strings.HasPrefix(p, "examples/") && strings.HasSuffix(p, "workflow.yml")
	})
	if len(list) < 4 {
		t.Fatalf("only found %v", list)
	}
	pinned := regexp.MustCompile(`^actions/[a-z-]+@[0-9a-f]{40}$`)
	for _, path := range list {
		text := read(t, path)
		var w workflow
		if err := yaml.Unmarshal([]byte(text), &w); err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		on := triggers(w)
		if len(on) == 0 || slices.Contains(on, "pull_request_target") || slices.Contains(on, "workflow_run") {
			t.Errorf("%s: triggers %v", path, on)
		}
		if len(w.Permissions) != 1 || w.Permissions["contents"] != "read" {
			t.Errorf("%s: default permissions are %v", path, w.Permissions)
		}
		untrusted := slices.Contains(on, "pull_request")
		if untrusted && (strings.Contains(text, "secrets.") || strings.Contains(text, "github.token")) {
			t.Errorf("%s: a pull request workflow uses credentials", path)
		}
		for name, job := range w.Jobs {
			if job.Timeout == 0 {
				t.Errorf("%s: job %s has no time limit", path, name)
			}
			for scope, level := range job.Permissions {
				if untrusted && level != "read" {
					t.Errorf("%s: job %s may write %s", path, name, scope)
				}
			}
			for _, step := range job.Steps {
				if step.Uses != "" && !pinned.MatchString(step.Uses) {
					t.Errorf("%s: %s is not pinned to a commit", path, step.Uses)
				}
				if strings.HasPrefix(step.Uses, "actions/checkout@") && step.With["persist-credentials"] != false {
					t.Errorf("%s: checkout keeps credentials", path)
				}
				if strings.Contains(step.Run, "${{") {
					t.Errorf("%s: a script contains an expression: %s", path, step.Run)
				}
			}
		}
	}
}

func TestDocumentationLinks(t *testing.T) {
	link := regexp.MustCompile(`\]\(([^)\s]+)\)`)
	for _, path := range files(t, func(p string) bool { return strings.HasSuffix(p, ".md") && !strings.HasPrefix(p, "ModuleEvidence_") }) {
		for _, m := range link.FindAllStringSubmatch(read(t, path), -1) {
			target, _, _ := strings.Cut(m[1], "#")
			if target == "" || strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			if _, err := os.Stat(filepath.Join(root, filepath.Dir(path), target)); err != nil {
				t.Errorf("%s links to %s, which does not exist", path, target)
			}
		}
	}
}

func TestExamplesRunOffline(t *testing.T) {
	if testing.Short() || runtime.GOOS == "windows" {
		t.Skip("runs shell scripts")
	}
	bin := filepath.Join(t.TempDir(), "moduleevidence")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "../../cmd/moduleevidence").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for name, want := range map[string]string{"offline-audit": "refused with exit code 4", "dependency-review": "MIT (detected, file scope) -> ISC", "sbom-enrichment": "1 components matched"} {
		cmd := exec.CommandContext(t.Context(), "sh", filepath.Join(root, "examples", name, "run.sh"))
		cmd.Env = append(os.Environ(), "MODULEEVIDENCE="+bin, "TMPDIR="+t.TempDir())
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), want) {
			t.Errorf("%s: %v, want %q in:\n%s", name, err, want, out)
		}
	}
}

func TestT55LibraryExampleNeedsNoCommand(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go command")
	}
	cmd := exec.CommandContext(t.Context(), "go", "test", "-count=1", "./...")
	cmd.Dir = filepath.Join(root, "examples", "library-consumer")
	cmd.Env = append(os.Environ(), "GOPROXY=off", "GOFLAGS=-mod=mod")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v: %s", err, out)
	}
	if text := read(t, "examples/library-consumer/main.go"); strings.Contains(text, "os/exec") || strings.Contains(text, "/internal/") {
		t.Error("the example depends on the command or on internal packages")
	}
}
