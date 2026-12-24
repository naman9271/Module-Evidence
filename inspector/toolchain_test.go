package inspector_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/testkit"
	"github.com/naman9271/Module-Evidence/internal/testkit/capture"
)

func goDownload(t *testing.T, srv *testkit.Server, ref string) (sum, gomod string, err error) {
	t.Helper()
	goTool, lookErr := exec.LookPath("go")
	if lookErr != nil {
		t.Skip("the go command is not available")
	}
	dir := t.TempDir()
	cmd := exec.CommandContext(t.Context(), goTool, "mod", "download", "-json", ref)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOPROXY="+srv.URL, "GOSUMDB="+srv.Key+" "+srv.URL+"/sumdb", "GOMODCACHE="+filepath.Join(dir, "cache"),
		"GOPATH="+filepath.Join(dir, "path"), "GOFLAGS=-modcacherw", "GOPRIVATE=", "GONOSUMDB=", "GONOPROXY=", "GOENV=off", "GOTOOLCHAIN=local", "GO111MODULE=on")
	out, err := cmd.Output()
	var got struct{ Sum, GoModSum, Error string }
	if jsonErr := json.Unmarshal(out, &got); jsonErr != nil {
		t.Fatalf("go mod download: %v: %s", err, out)
	}
	return got.Sum, got.GoModSum, err
}

func TestT07T10GoToolchainAgrees(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go command")
	}
	for _, name := range []string{"root-mit", "uppercase-path", "major-suffix", "pseudo-version", "pre-release", "incompatible", "nested-module-root-license", "manifest-differs"} {
		f := testkit.FixtureNamed(t, capture.FixtureDir(), name)
		srv := f.Serve(t)
		sum, gomod, err := goDownload(t, srv, f.Module+"@"+f.Version)
		if err != nil {
			t.Errorf("%s: the go command refused a fixture that should be valid: %v", name, err)
			continue
		}
		r := capture.Run(t, capture.Inspector(t, f.Config(srv)), capture.Request(t, f)).Report
		got := map[evidence.ArtifactKind]string{}
		for _, a := range r.Artifacts {
			got[a.Kind] = a.GoH1
		}
		if got[evidence.ArtifactZip] != sum || got[evidence.ArtifactMod] != gomod {
			t.Errorf("%s: %s and %s, the go command says %s and %s", name, got[evidence.ArtifactZip], got[evidence.ArtifactMod], sum, gomod)
		}
	}
}

func TestT09T18GoToolchainAlsoRefuses(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go command")
	}
	for _, name := range []string{"log-mismatch", "zip-case-collision", "zip-duplicate", "zip-foreign-prefix", "zip-traversal", "zip-garbage", "zip-truncated"} {
		f := testkit.FixtureNamed(t, capture.FixtureDir(), name)
		srv := f.Serve(t)
		if _, _, err := goDownload(t, srv, f.Module+"@"+f.Version); err == nil {
			t.Errorf("%s: the go command accepts what this tool rejects", name)
		}
	}
}
