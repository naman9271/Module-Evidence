package inspector_test

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/testkit"
	"github.com/naman9271/Module-Evidence/internal/testkit/capture"
	"github.com/naman9271/Module-Evidence/internal/testkit/texts"
)

func small(name string) testkit.Module {
	path := "example.org/" + name
	return testkit.Module{Path: path, Version: "v1.0.0", Files: map[string]string{"go.mod": "module " + path + "\n", "LICENSE": texts.MIT(name)}}
}

func count(list []string, want string) int {
	n := 0
	for _, s := range list {
		if s == want {
			n++
		}
	}
	return n
}

func TestT35MaliciousRedirect(t *testing.T) {
	for _, target := range []string{"http://169.254.169.254/latest/meta-data", "http://127.0.0.1:1/x", "file:///etc/passwd", "https://attacker.example/m.zip"} {
		srv := testkit.New(t, small("m"))
		srv.Handle("/example.org/m/@v/v1.0.0.zip", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, http.StatusFound) })
		r := capture.Run(t, capture.Inspector(t, srv.Config()), inspector.Request{Path: "example.org/m", Version: "v1.0.0"}).Report
		if r.Run.Completion != evidence.Incomplete || !slices.Contains(r.Run.IncompleteCause, "zip_blocked_by_policy") {
			t.Errorf("%s: %s %v", target, r.Run.Completion, r.Run.IncompleteCause)
		}
	}
}

func TestT37ParallelIdenticalRequests(t *testing.T) {
	srv := testkit.New(t, small("m"))
	cfg := srv.Config()
	cfg.Network.Workers = 16
	i := capture.Inspector(t, cfg)
	requests := slices.Repeat([]inspector.Request{{Path: "example.org/m", Version: "v1.0.0"}}, 32)
	out, err := i.InspectAll(t.Context(), requests, inspector.BatchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range out {
		if o.Err != nil || o.Result.Report.Run.Completion != evidence.Complete || o.Result.Report.SemanticDigest != out[0].Result.Report.SemanticDigest {
			t.Fatalf("%+v", o)
		}
	}
}

func TestCacheIsReusedAndRepaired(t *testing.T) {
	srv := testkit.New(t, small("m"))
	dir := t.TempDir()
	run := func() *inspector.Result {
		i := capture.Inspector(t, srv.Config(), func(o *inspector.Options) { o.CacheDir = dir })
		defer i.Close()
		return capture.Run(t, i, inspector.Request{Path: "example.org/m", Version: "v1.0.0"})
	}
	const zip = "/example.org/m/@v/v1.0.0.zip"
	first := run()
	run()
	if n := count(srv.Requests(), zip); n != 1 {
		t.Errorf("zip fetched %d times", n)
	}
	n := slices.IndexFunc(first.Report.Artifacts, func(a evidence.Artifact) bool { return a.Kind == evidence.ArtifactZip })
	name := strings.TrimPrefix(first.Report.Artifacts[n].ID, "sha256:")
	path := filepath.Join(dir, "blobs", "sha256", name[:2], name)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("poison"), 0o600); err != nil {
		t.Fatal(err)
	}
	again := run()
	if again.Report.SemanticDigest != first.Report.SemanticDigest || again.Report.Run.Completion != evidence.Complete {
		t.Errorf("%+v", again.Report.Run)
	}
	if n := count(srv.Requests(), zip); n != 2 {
		t.Errorf("zip fetched %d times after the cache was damaged", n)
	}
}

func TestResumeNeedsTheSameConfiguration(t *testing.T) {
	srv := testkit.New(t, small("m"))
	dir := t.TempDir()
	req := []inspector.Request{{Path: "example.org/m", Version: "v1.0.0"}}
	offline := false
	run := func(cfg config.Config, resume map[string]string) inspector.Outcome {
		i := capture.Inspector(t, cfg, func(o *inspector.Options) { o.CacheDir, o.Offline = dir, offline })
		defer i.Close()
		out, err := i.InspectAll(t.Context(), req, inspector.BatchOptions{Resume: resume})
		if err != nil {
			t.Fatal(err)
		}
		return out[0]
	}
	first := run(srv.Config(), nil)
	saved := map[string]string{"example.org/m@v1.0.0": first.Result.Digest}
	if !run(srv.Config(), saved).Resumed {
		t.Error("a finished module was not reused")
	}
	changed := srv.Config()
	changed.License.MinCoveragePercent = 99
	if run(changed, saved).Resumed {
		t.Error("a result from another configuration was reused")
	}
	if run(srv.Config(), map[string]string{"example.org/m@v1.0.0": "sha256:" + strings.Repeat("0", 64)}).Resumed {
		t.Error("an unknown digest was reused")
	}
	offline = true
	unchecked := run(srv.Config(), nil)
	offline = false
	again := run(srv.Config(), map[string]string{"example.org/m@v1.0.0": unchecked.Result.Digest})
	if again.Resumed || again.Result.Report.Assurance.ZipVsSumDB != "match" {
		t.Errorf("an offline result was reused for an online run: %+v", again.Result.Report.Assurance)
	}
	req[0].Path = "example.org/other"
	if run(srv.Config(), map[string]string{"example.org/other@v1.0.0": first.Result.Digest}).Resumed {
		t.Error("the report of another module was reused")
	}
}

func TestInvalidRequestsMakeNoTraffic(t *testing.T) {
	srv := testkit.New(t)
	i := capture.Inspector(t, srv.Config())
	for _, r := range []inspector.Request{{}, {Path: "example.org/m"}, {Path: "example.org/m", Version: "latest"}, {Path: "../m", Version: "v1.0.0"}, {Path: "example.org/m/v2", Version: "v1.0.0"}} {
		if _, err := i.Inspect(t.Context(), r); !errors.Is(err, inspector.ErrInvalidModule) {
			t.Errorf("%+v: %v", r, err)
		}
	}
	if _, err := inspector.New(t.Context(), inspector.Options{}); err == nil {
		t.Error("an empty configuration was accepted")
	}
	if n := len(srv.Requests()); n != 0 {
		t.Errorf("%d requests", n)
	}
}

func TestLocalFiles(t *testing.T) {
	m := small("m")
	dir := t.TempDir()
	zip, mod := filepath.Join(dir, "m.zip"), filepath.Join(dir, "go.mod")
	if err := os.WriteFile(zip, testkit.ModuleZip(m.Path, m.Version, m.Files), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mod, []byte(m.Files["go.mod"]), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Sources.SumDB = false
	i := capture.Inspector(t, cfg, func(o *inspector.Options) { o.Offline = true })
	r := capture.Run(t, i, inspector.Request{Path: m.Path, Version: m.Version, ZipFile: zip, ModFile: mod})
	if strings.Contains(string(r.Data), dir) {
		t.Error("the report contains a local path")
	}
	if r.Report.Assurance.ZipStructure != "valid" || r.Report.Assurance.LicenseEvidence != "detected" {
		t.Errorf("%+v", r.Report.Assurance)
	}
	if _, err := i.Inspect(t.Context(), inspector.Request{Path: m.Path, Version: m.Version, ZipFile: filepath.Join(dir, "none"), ModFile: mod}); err == nil {
		t.Error("a missing file was accepted")
	}
}

func declared(r *evidence.Report) []string {
	var out []string
	for _, c := range r.Claims {
		if c.Predicate == evidence.PredicateLicenseDeclared {
			out = append(out, c.Value.RawText)
		}
	}
	return out
}

func TestHeaderLineCutByTheLimitIsNotRead(t *testing.T) {
	m := small("m")
	tag := "// SPDX-License-Identifier: MIT AND LicenseRef-Proprietary\n"
	pad := "//" + strings.Repeat("x", 4096-strings.Index(tag, " AND")-3) + "\n"
	m.Files["cut.go"] = pad + tag + "package m\n"
	m.Files["whole.go"] = "// SPDX-License-Identifier: ISC\n" + pad + tag + "package m\n"
	srv := testkit.New(t, m)
	r := capture.Run(t, capture.Inspector(t, srv.Config()), inspector.Request{Path: m.Path, Version: m.Version}).Report
	if got := declared(r); !slices.Equal(got, []string{"ISC"}) {
		t.Errorf("%q", got)
	}
}

func TestLicenseTagsAreBounded(t *testing.T) {
	tags := func(prefix string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "// SPDX-License-Identifier: %s%d\n", prefix, i)
		}
		return b.String()
	}
	inOneFile, inManyFiles := small("one"), small("many")
	inOneFile.Files["LICENSE"] += "\n" + tags("x", 5000)
	for i := range 40 {
		inManyFiles.Files[fmt.Sprintf("f%d.go", i)] = tags(fmt.Sprintf("y%d-", i), 30) + "package m\n"
	}
	for limit, m := range map[int]testkit.Module{32: inOneFile, 500: inManyFiles} {
		srv := testkit.New(t, m)
		r := capture.Run(t, capture.Inspector(t, srv.Config()), inspector.Request{Path: m.Path, Version: m.Version}).Report
		if n := len(declared(r)); n != limit {
			t.Errorf("%s: %d declarations, want %d", m.Path, n, limit)
		}
		if r.Run.Completion != evidence.Incomplete || !slices.Contains(r.Limitations, "license_declarations_truncated") || r.Assurance.LicenseEvidence != "incomplete" {
			t.Errorf("%s: %+v %v %s", m.Path, r.Run.IncompleteCause, r.Limitations, r.Assurance.LicenseEvidence)
		}
	}
}

func TestFullCacheIsReported(t *testing.T) {
	m := small("m")
	noise := make([]byte, 2<<20)
	if _, err := rand.Read(noise); err != nil {
		t.Fatal(err)
	}
	m.Files["noise.bin"] = string(noise)
	cfg := testkit.New(t, m).Config()
	cfg.Limits.CacheBytes = 1 << 20
	cfg.Sources.SumDBProof = true
	dir := t.TempDir()
	i := capture.Inspector(t, cfg, func(o *inspector.Options) { o.CacheDir = dir })
	r := capture.Run(t, i, inspector.Request{Path: m.Path, Version: m.Version}).Report
	if !slices.Contains(r.Run.IncompleteCause, "cache_quota_exceeded") {
		t.Fatalf("%+v", r.Run)
	}
	proofs := 0
	for _, a := range r.Artifacts {
		if a.Disposition != evidence.DispositionDigestOnly {
			t.Errorf("%s is recorded as %s", a.Kind, a.Disposition)
		}
		if a.Kind == evidence.ArtifactSumDBProof {
			proofs++
		}
	}
	if proofs != 1 {
		t.Errorf("%d proofs", proofs)
	}
}
