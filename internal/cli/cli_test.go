package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/cli"
	"github.com/naman9271/Module-Evidence/internal/testkit"
	"github.com/naman9271/Module-Evidence/internal/testkit/capture"
	"github.com/naman9271/Module-Evidence/internal/testkit/texts"
)

type env struct {
	t      *testing.T
	srv    *testkit.Server
	dir    string
	policy string
	now    time.Time
	vars   map[string]string
	stdin  string
	stdout bytes.Buffer
	stderr bytes.Buffer
}

func newEnv(t *testing.T, tune func(*config.Config), modules ...testkit.Module) *env {
	t.Helper()
	e := &env{t: t, srv: testkit.New(t, modules...), dir: t.TempDir(), now: capture.Now}
	e.vars = map[string]string{"GOENV": "off", "MODULEEVIDENCE_CACHE": filepath.Join(e.dir, "cache")}
	cfg := e.srv.Config()
	cfg.Name = "test"
	if tune != nil {
		tune(&cfg)
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.policy = e.write("config.yaml", string(data))
	return e
}

func (e *env) path(name string) string { return filepath.Join(e.dir, name) }

func (e *env) write(name, text string) string {
	e.t.Helper()
	if err := os.WriteFile(e.path(name), []byte(text), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return e.path(name)
}

func (e *env) read(name string) string {
	e.t.Helper()
	data, err := os.ReadFile(e.path(name))
	if err != nil {
		e.t.Fatal(err)
	}
	return string(data)
}

func (e *env) runContext(ctx context.Context, args ...string) int {
	e.stdout.Reset()
	e.stderr.Reset()
	app := &cli.App{
		Stdout: &e.stdout, Stderr: &e.stderr, Stdin: strings.NewReader(e.stdin),
		Getenv: func(k string) string { return e.vars[k] }, Now: func() time.Time { return e.now },
		Tune: func(o *inspector.Options) { o.RetryBackoff = time.Millisecond },
	}
	return app.Run(ctx, args)
}

func (e *env) want(code int, args ...string) {
	e.t.Helper()
	if got := e.runContext(e.t.Context(), args...); got != code {
		e.t.Fatalf("%v: exit %d, want %d\nstdout: %s\nstderr: %s", args, got, code, e.stdout.String(), e.stderr.String())
	}
}

func mod(name, version, license string) testkit.Module {
	path := "example.org/" + name
	files := map[string]string{"go.mod": "module " + path + "\n", "m.go": "package m\n"}
	if license != "" {
		files["LICENSE"] = texts.License(license)
	}
	return testkit.Module{Path: path, Version: version, Files: files, DepsDev: testkit.DepsDev(path, version, license)}
}

func fixtureEnv(t *testing.T, name string) (*env, string) {
	t.Helper()
	f := testkit.FixtureNamed(t, capture.FixtureDir(), name)
	e := newEnv(t, nil, f.Served())
	return e, f.Module + "@" + f.Version
}

func TestInspect(t *testing.T) {
	e := newEnv(t, nil, mod("a", "v1.0.0", "MIT"))
	e.want(cli.ExitOK, "inspect", "example.org/a@v1.0.0", "--config", e.policy)
	if !strings.Contains(e.stdout.String(), "LICENSE: MIT") {
		t.Error(e.stdout.String())
	}
	e.want(cli.ExitOK, "inspect", "--config", e.policy, "--strict", "--format", "json", "example.org/a@v1.0.0")
	if _, err := evidence.DecodeReport(e.stdout.Bytes()); err != nil {
		t.Errorf("standard output is not a report: %v", err)
	}
	e.want(cli.ExitOK, "inspect", "example.org/a@v1.0.0", "--config", e.policy, "--format", "jsonl")
	if strings.Count(e.stdout.String(), "\n") != 1 {
		t.Error("jsonl output is not one line")
	}
	e.want(cli.ExitOK, "inspect", "example.org/a@v1.0.0", "--config", e.policy, "--out", e.path("r.json"))
	if e.stdout.Len() != 0 {
		t.Errorf("unexpected output %q", e.stdout.String())
	}
	e.want(cli.ExitUsage, "inspect", "example.org/a@v1.0.0", "--config", e.policy, "--out", e.path("r.json"))
	e.srv.ResetRequests()
	e.want(cli.ExitOK, "inspect", "example.org/a@v1.0.0", "--config", e.policy, "--offline", "--force", "--out", e.path("r.json"))
	if n := len(e.srv.Requests()); n != 0 {
		t.Errorf("--offline made %d requests", n)
	}
	e.want(cli.ExitIncomplete, "inspect", "example.org/a@v1.0.0", "--config", e.policy, "--offline", "--no-cache")
	if n := len(e.srv.Requests()); n != 0 {
		t.Errorf("--offline made %d requests", n)
	}
}

func TestExitCodes(t *testing.T) {
	for _, c := range []struct {
		fixture string
		args    []string
		code    int
	}{
		{"root-mit", nil, cli.ExitOK},
		{"no-license", nil, cli.ExitOK},
		{"log-mismatch", nil, cli.ExitIntegrity},
		{"zip-traversal", nil, cli.ExitIntegrity},
		{"log-absent", nil, cli.ExitIncomplete},
		{"log-absent", []string{"--strict"}, cli.ExitIncomplete},
		{"manifest-differs", []string{"--strict"}, cli.ExitPolicy},
	} {
		e, ref := fixtureEnv(t, c.fixture)
		e.want(c.code, append([]string{"inspect", ref, "--config", e.policy}, c.args...)...)
	}
}

func TestT14StrictWithoutLog(t *testing.T) {
	e := newEnv(t, nil, mod("a", "v1.0.0", "MIT"))
	e.srv.Handle("/sumdb/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	e.want(cli.ExitIncomplete, "inspect", "example.org/a@v1.0.0", "--config", e.policy, "--strict", "--format", "json")
	if !strings.Contains(e.stderr.String(), "policy strict-integrity-v1: fail") {
		t.Error(e.stderr.String())
	}
}

func TestT15PinConflict(t *testing.T) {
	e := newEnv(t, nil, mod("a", "v1.0.0", "MIT"))
	sum := e.write("go.sum", "example.org/a v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
	e.want(cli.ExitIntegrity, "inspect", "example.org/a@v1.0.0", "--config", e.policy, "--go-sum", sum, "--format", "json")
	r, err := evidence.DecodeReport(e.stdout.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if r.Assurance.ZipVsBaseline != "mismatch" || r.Assurance.ZipVsSumDB != "match" {
		t.Errorf("%+v", r.Assurance)
	}
}

func TestT16PrivateModules(t *testing.T) {
	m := mod("secret", "v1.0.0", "MIT")
	e := newEnv(t, nil, m)
	e.vars["GOPRIVATE"] = "example.org/secret"
	e.want(cli.ExitUsage, "inspect", "example.org/secret@v1.0.0", "--config", e.policy, "--depsdev", "--lifecycle")
	e.vars["GOPRIVATE"] = ""
	e.want(cli.ExitUsage, "inspect", "example.org/secret@v1.0.0", "--config", e.policy, "--private", "example.org/*")
	zip := e.write("m.zip", string(testkit.ModuleZip(m.Path, m.Version, m.Files)))
	gomod := e.write("m.mod", m.Files["go.mod"])
	local := []string{"inspect", "example.org/secret@v1.0.0", "--config", e.policy, "--private", "example.org/*", "--zip", zip, "--mod", gomod}
	e.want(cli.ExitOK, local...)
	e.want(cli.ExitIncomplete, append(local, "--depsdev", "--lifecycle")...)
	if got := e.srv.Requests(); len(got) != 0 {
		t.Errorf("a private module caused requests: %v", got)
	}
	if strings.Contains(e.stdout.String(), e.dir) {
		t.Error("output contains a local path")
	}
}

func TestUsageErrors(t *testing.T) {
	e := newEnv(t, nil)
	file := e.write("x.json", "{}")
	for _, args := range [][]string{
		nil, {"nonsense"}, {"inspect"}, {"inspect", "example.org/a"}, {"inspect", "example.org/a@latest"}, {"inspect", "../x@v1.0.0"},
		{"inspect", "example.org/a@v1.0.0", "extra"}, {"inspect", "--unknown", "x"}, {"inspect", "example.org/a@v1.0.0", "--format", "xml"},
		{"inspect", "example.org/a@v1.0.0", "--bundle", "full"}, {"inspect", "example.org/a@v1.0.0", "--bundle", "huge", "--out", "x"},
		{"inspect", "example.org/a@v1.0.0", "--directory"}, {"inspect", "example.org/a@v1.0.0", "--config", e.path("none")},
		{"inspect", "example.org/a@v1.0.0", "--no-cache", "--cache-dir", "x"}, {"inspect", "example.org/a@v1.0.0", "--cache-dir", filepath.Dir(file)}, {"inspect", "example.org/a@v1.0.0", "--workers", "0"},
		{"inspect", "example.org/a@v1.0.0", "--proxy", "nohost"}, {"inspect", "example.org/a@v1.0.0", "--go-sum", e.path("none")},
		{"verify"}, {"verify", e.path("none")}, {"verify", file, "--offline=false"}, {"verify", file, "--manifest-pin", "abc"},
		{"inventory"}, {"inventory", "--input", file, "--scope", "world"}, {"inventory", "--input", e.path("none")}, {"inventory", "--input", file},
		{"collect"}, {"collect", "--inventory", file, "--manifest", file, "--out", "x"}, {"collect", "--inventory", file}, {"collect", "--inventory", file, "--out", e.path("o"), "--resume", "--no-cache"},
		{"diff", file}, {"policy"}, {"policy", "check"}, {"enrich", file}, {"dataset"}, {"dataset", "build"}, {"dataset", "validate"},
		{"cache"}, {"cache", "status"}, {"cache", "gc", "--dry-run", "--apply"}, {"cache", "unpin", "x"}, {"schema"}, {"schema", "none"}, {"version", "x"},
	} {
		if code := e.runContext(t.Context(), args...); code != cli.ExitUsage {
			t.Errorf("%v: exit %d, want 2: %s", args, code, e.stderr.String())
		}
		if e.stdout.Len() != 0 {
			t.Errorf("%v wrote to standard output", args)
		}
	}
	if len(e.srv.Requests()) != 0 {
		t.Error("a usage error caused a request")
	}
	if _, err := os.Stat(e.vars["MODULEEVIDENCE_CACHE"]); err == nil {
		t.Error("a usage error created the cache")
	}
}

func TestHelpAndSmallCommands(t *testing.T) {
	e := newEnv(t, nil)
	for _, args := range [][]string{{"help"}, {"--help"}, {"inspect", "-h"}, {"policy", "check", "-h"}, {"dataset", "build", "-h"}} {
		e.want(cli.ExitOK, args...)
	}
	e.want(cli.ExitOK, "schema", "report")
	if !json.Valid(e.stdout.Bytes()) {
		t.Error("schema output is not JSON")
	}
	e.want(cli.ExitOK, "version")
	if !strings.Contains(e.stdout.String(), "licensecheck") {
		t.Error(e.stdout.String())
	}
	e.want(cli.ExitOK, "version", "--format", "json")
}

func TestT30T32Verify(t *testing.T) {
	e := newEnv(t, nil, mod("a", "v1.0.0", "MIT"))
	b := e.path("e.bundle")
	e.want(cli.ExitOK, "inspect", "example.org/a@v1.0.0", "--config", e.policy, "--depsdev", "--bundle", "full", "--out", b)
	if !strings.Contains(e.stderr.String(), "check their licences") {
		t.Error("no redistribution notice")
	}
	_, digest, _ := strings.Cut(e.stderr.String(), "manifest digest ")
	digest, _, _ = strings.Cut(digest, "\n")
	e.srv.ResetRequests()
	e.srv.Close()
	e.want(cli.ExitOK, "verify", b, "--config", e.policy, "--replay", "--offline", "--manifest-pin", digest, "--format", "json")
	v, err := evidence.DecodeBundleVerification(e.stdout.Bytes())
	if err != nil || v.AchievedLevel != evidence.L2 {
		t.Errorf("%+v %v", v, err)
	}
	e.want(cli.ExitIntegrity, "verify", b, "--manifest-pin", "sha256:"+strings.Repeat("0", 64))
	data := []byte(e.read("e.bundle"))
	data[len(data)*2/3] ^= 1
	bad := e.write("bad.bundle", string(data))
	e.want(cli.ExitIntegrity, "verify", bad)
	e.want(cli.ExitIntegrity, "policy", "check", bad)
	e.want(cli.ExitIntegrity, "verify", e.write("junk", "junk"))
}

func TestT31VerifyMinimal(t *testing.T) {
	e := newEnv(t, nil, mod("a", "v1.0.0", "MIT"))
	e.want(cli.ExitOK, "inspect", "example.org/a@v1.0.0", "--config", e.policy, "--bundle", "minimal", "--out", e.path("m"))
	e.want(cli.ExitOK, "verify", e.path("m"))
	e.want(cli.ExitIncomplete, "verify", e.path("m"), "--replay")
}

func TestT34ReportFromTheFuture(t *testing.T) {
	e := newEnv(t, nil, mod("a", "v1.0.0", "MIT"))
	e.want(cli.ExitOK, "inspect", "example.org/a@v1.0.0", "--config", e.policy, "--out", e.path("r.json"))
	future := e.write("f.json", strings.Replace(e.read("r.json"), `"schema_version": "0.1.0"`, `"schema_version": "1.0.0"`, 1))
	e.want(cli.ExitIntegrity, "policy", "check", future)
	if !strings.Contains(e.stderr.String(), "major version 1") {
		t.Error(e.stderr.String())
	}
}

func TestT36Interrupted(t *testing.T) {
	e := newEnv(t, nil, mod("a", "v1.0.0", "MIT"))
	ctx, cancel := context.WithCancel(t.Context())
	e.srv.Handle("/example.org/a/@v/v1.0.0.zip", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100000")
		_, _ = w.Write([]byte("PK"))
		w.(http.Flusher).Flush()
		cancel()
		<-r.Context().Done()
	})
	if code := e.runContext(ctx, "inspect", "example.org/a@v1.0.0", "--config", e.policy, "--bundle", "full", "--out", e.path("b")); code == cli.ExitOK {
		t.Error("an interrupted run succeeded")
	}
	if _, err := os.Stat(e.path("b")); err == nil {
		t.Error("an interrupted run left a bundle")
	}
	entries, err := os.ReadDir(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range entries {
		if x.Name() != "cache" && x.Name() != "config.yaml" {
			t.Errorf("an interrupted run left %s", x.Name())
		}
	}
}

func TestT45RateLimitedService(t *testing.T) {
	e := newEnv(t, nil, mod("a", "v1.0.0", "MIT"))
	const path = "/v3/systems/go/packages/example.org/a/versions/v1.0.0"
	e.srv.Handle(path, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	e.want(cli.ExitIncomplete, "inspect", "example.org/a@v1.0.0", "--config", e.policy, "--depsdev", "--format", "json")
	r, err := evidence.DecodeReport(e.stdout.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, p := range e.srv.Requests() {
		if p == path {
			n++
		}
	}
	if n < 2 || n > 5 {
		t.Errorf("%d attempts", n)
	}
	if r.Assurance.ZipVsSumDB != "match" || r.Assurance.LicenseEvidence != "detected" {
		t.Errorf("local evidence was lost: %+v", r.Assurance)
	}
}

func goList(modules ...string) string {
	out := `{"Path":"example.org/app","Main":true}`
	for _, m := range modules {
		path, version, _ := strings.Cut(m, "@")
		out += fmt.Sprintf("\n{\"Path\":%q,\"Version\":%q}", path, version)
	}
	return out
}

func TestT51PartialBatchCanBeResumed(t *testing.T) {
	e := newEnv(t, nil, mod("a", "v1.0.0", "MIT"), mod("b", "v1.0.0", "ISC"), mod("c", "v1.0.0", ""))
	broken := true
	e.srv.Handle("/example.org/b/@v/v1.0.0.zip", func(w http.ResponseWriter, _ *http.Request) {
		if broken {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		m := mod("b", "v1.0.0", "ISC")
		_, _ = w.Write(testkit.ModuleZip(m.Path, m.Version, m.Files))
	})
	e.stdin = goList("example.org/a@v1.0.0", "example.org/b@v1.0.0", "example.org/c@v1.0.0")
	e.want(cli.ExitOK, "inventory", "--input", "-", "--out", e.path("inv.json"))
	args := []string{"collect", "--inventory", e.path("inv.json"), "--config", e.policy, "--out", e.path("b"), "--bundle", "full", "--format", "json"}
	e.want(cli.ExitIncomplete, args...)
	var attempts []evidence.Attempt
	if err := json.Unmarshal(e.stdout.Bytes(), &attempts); err != nil {
		t.Fatal(err)
	}
	var states []string
	for _, a := range attempts {
		states = append(states, a.Path+"="+string(a.Status))
	}
	if !slices.Equal(states, []string{"example.org/a=complete", "example.org/b=incomplete", "example.org/c=complete"}) {
		t.Errorf("%v", states)
	}
	e.want(cli.ExitOK, "verify", e.path("b"))
	if _, err := os.Stat(e.path("b.progress.json")); err != nil {
		t.Fatal("no saved progress")
	}
	broken = false
	e.srv.ResetRequests()
	e.want(cli.ExitOK, append(args, "--resume", "--force")...)
	for _, r := range e.srv.Requests() {
		if strings.HasPrefix(r, "/example.org/a/") || strings.HasPrefix(r, "/example.org/c/") {
			t.Errorf("a finished module was fetched again: %s", r)
		}
	}
	if strings.Count(e.stderr.String(), "(saved result)") != 2 {
		t.Error(e.stderr.String())
	}
	if _, err := os.Stat(e.path("b.progress.json")); err == nil {
		t.Error("progress file was left after success")
	}
	e.want(cli.ExitOK, "verify", e.path("b"), "--config", e.policy, "--replay")
	e.want(cli.ExitUsage, append(args, "--resume", "--force")...)
}

func TestErrorsDoNotPutLocalPathsIntoOutput(t *testing.T) {
	e := newEnv(t, nil, mod("a", "v1.0.0", "MIT"))
	e.want(cli.ExitOK, "inspect", "example.org/a@v1.0.0", "--config", e.policy)
	if err := os.RemoveAll(filepath.Join(e.dir, "cache", "manifests")); err != nil {
		t.Fatal(err)
	}
	e.stdin = goList("example.org/a@v1.0.0")
	e.want(cli.ExitOK, "inventory", "--input", "-", "--out", e.path("inv.json"))
	blocked := false
	e.srv.Handle("/example.org/a/@v/v1.0.0.info", nil)
	e.srv.Handle("/sumdb/", func(w http.ResponseWriter, _ *http.Request) {
		if !blocked {
			blocked = true
			if err := os.RemoveAll(filepath.Join(e.dir, "cache", "manifests")); err != nil {
				t.Error(err)
			}
		}
		w.WriteHeader(http.StatusNotFound)
	})
	e.vars["MODULEEVIDENCE_CACHE"] = filepath.Join(e.dir, "cache")
	if err := os.RemoveAll(filepath.Join(e.dir, "cache", "sumdb")); err != nil {
		t.Fatal(err)
	}
	e.want(cli.ExitInternal, "collect", "--inventory", e.path("inv.json"), "--config", e.policy, "--out", e.path("b"), "--directory", "--format", "json")
	if out := e.stdout.String() + e.read("b/manifest.json"); strings.Contains(out, e.dir) || !strings.Contains(out, `"reason": "local_storage_error"`) {
		t.Errorf("%s", out)
	}
	if !strings.Contains(e.stderr.String(), e.dir) {
		t.Errorf("the message for the user has no details: %s", e.stderr.String())
	}
}

func TestT41UncollectableModules(t *testing.T) {
	e := newEnv(t, nil, mod("a", "v1.0.0", "MIT"))
	e.stdin = goList("example.org/a@v1.0.0") + `{"Path":"example.org/l","Version":"v1.0.0","Replace":{"Path":"/home/someone/l"}}`
	e.want(cli.ExitIncomplete, "inventory", "--input", "-", "--out", e.path("inv.json"))
	e.want(cli.ExitIncomplete, "collect", "--inventory", e.path("inv.json"), "--config", e.policy, "--out", e.path("b"), "--format", "jsonl")
	if strings.Count(e.stdout.String(), "\n") != 2 || strings.Contains(e.stdout.String()+e.read("inv.json")+e.read("b"), "someone") {
		t.Error(e.stdout.String())
	}
	for _, r := range e.srv.Requests() {
		if strings.Contains(r, "/l/") {
			t.Errorf("request for a locally replaced module: %s", r)
		}
	}
}

func TestT47T48DiffAndPolicy(t *testing.T) {
	e := newEnv(t, nil, mod("a", "v1.0.0", "MIT"), mod("a", "v1.1.0", ""))
	for _, v := range []string{"v1.0.0", "v1.1.0"} {
		e.want(cli.ExitOK, "inspect", "example.org/a@"+v, "--config", e.policy, "--bundle", "minimal", "--out", e.path(v))
	}
	e.want(cli.ExitOK, "diff", e.path("v1.0.0"), e.path("v1.1.0"))
	e.want(cli.ExitPolicy, "diff", e.path("v1.0.0"), e.path("v1.1.0"), "--exit-code", "--format", "json")
	if _, err := evidence.DecodeDiff(e.stdout.Bytes()); err != nil {
		t.Error(err)
	}
	e.want(cli.ExitOK, "diff", e.path("v1.0.0"), e.path("v1.0.0"), "--exit-code")
	rules := "version: 1\nname: team\nlicense:\n  unknown: fail\n"
	plain := e.write("plain.yaml", rules)
	waived := e.write("waived.yaml", rules+"exceptions:\n  - match: {rule: license.unknown, module: example.org/a}\n    reason: read by hand\n    owner: team\n    created: 2026-01-01\n    expires: 2026-01-31\n")
	e.want(cli.ExitOK, "policy", "check", e.path("v1.0.0"), "--policy", plain)
	e.want(cli.ExitPolicy, "policy", "check", e.path("v1.1.0"), "--policy", plain)
	e.want(cli.ExitOK, "policy", "check", e.path("v1.1.0"), "--policy", plain, "--baseline", e.path("v1.1.0"))
	e.want(cli.ExitOK, "policy", "check", e.path("v1.1.0"), "--policy", waived)
	e.now = time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	e.want(cli.ExitPolicy, "policy", "check", e.path("v1.1.0"), "--policy", waived, "--format", "json")
	p, err := evidence.DecodePolicyResult(e.stdout.Bytes())
	if err != nil || len(p.ExpiredExceptions) != 1 {
		t.Errorf("%+v %v", p, err)
	}
	replay := e.write("replay.yaml", "version: 1\nverification:\n  require_offline_replay: true\n")
	e.want(cli.ExitPolicy, "policy", "check", e.path("v1.0.0"), "--policy", replay)
}

func TestT49T50Enrich(t *testing.T) {
	e := newEnv(t, nil, mod("a", "v1.0.0", "MIT"))
	e.want(cli.ExitOK, "inspect", "example.org/a@v1.0.0", "--config", e.policy, "--out", e.path("r.json"))
	const doc = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"a","purl":"pkg:golang/example.org/a@v1.0.0"}]SIG}`
	bom := e.write("bom.json", strings.Replace(doc, "SIG", "", 1))
	signed := e.write("signed.json", strings.Replace(doc, "SIG", `,"signature":{"algorithm":"ES256","value":"AAAA"}`, 1))
	e.want(cli.ExitOK, "enrich", bom, "--evidence", e.path("r.json"), "--out", e.path("out.json"))
	if _, err := evidence.DecodeSidecar([]byte(e.read("out.json.evidence.json"))); err != nil {
		t.Error(err)
	}
	e.want(cli.ExitUsage, "enrich", bom, "--evidence", e.path("r.json"), "--out", e.path("out.json"))
	e.want(cli.ExitUsage, "enrich", bom, "--evidence", e.path("r.json"), "--out", bom, "--force")
	e.want(cli.ExitUsage, "enrich", bom, "--evidence", e.path("r.json"), "--out", e.path("r.json"), "--force")
	before := e.read("signed.json")
	e.want(cli.ExitUsage, "enrich", signed, "--evidence", e.path("r.json"), "--out", e.path("s.json"))
	if _, err := os.Stat(e.path("s.json.evidence.json")); err == nil {
		t.Error("a refused run left a sidecar")
	}
	e.want(cli.ExitOK, "enrich", signed, "--evidence", e.path("r.json"), "--sidecar-only", "--out", e.path("s.json"))
	if e.read("signed.json") != before {
		t.Error("the signed input changed")
	}
}

const corpusHead = `{"schema_version":"0.1.0","kind":"corpus","name":"small","version":"0.1.0","selection_method":"chosen by hand for a test","modules":[`

func TestT52Dataset(t *testing.T) {
	e := newEnv(t, nil, mod("a", "v1.0.0", "MIT"), mod("b", "v1.0.0", ""))
	corpus := e.write("corpus.json", corpusHead+`{"path":"example.org/a","version":"v1.0.0","stratum":"x"},{"path":"example.org/b","version":"v1.0.0","stratum":"y"},{"path":"example.org/gone","version":"v1.0.0","stratum":"y"}]}`)
	e.want(cli.ExitIncomplete, "dataset", "build", "--manifest", corpus, "--config", e.policy, "--depsdev", "--out", e.path("d"))
	e.want(cli.ExitOK, "dataset", "validate", e.path("d"))
	if !strings.Contains(e.stdout.String(), "2 of 3") {
		t.Error(e.stdout.String())
	}
	e.srv.Close()
	e.want(cli.ExitIncomplete, "dataset", "build", "--manifest", corpus, "--evidence", e.path("d.capture.bundle"), "--out", e.path("again"))
	entries, err := os.ReadDir(e.path("d"))
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range entries {
		if e.read("d/"+x.Name()) != e.read("again/"+x.Name()) {
			t.Errorf("%s differs after a rebuild from the same evidence", x.Name())
		}
	}
	e.want(cli.ExitUsage, "dataset", "build", "--manifest", corpus, "--evidence", e.path("d.capture.bundle"), "--out", e.path("d"))
	e.want(cli.ExitUsage, "dataset", "build", "--manifest", corpus, "--evidence", e.path("d.capture.bundle"), "--out", e.path("p"), "--private", "example.org/b")
	if err := os.WriteFile(e.path("d/module.zip"), []byte("PK"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.want(cli.ExitIntegrity, "dataset", "validate", e.path("d"))
}

func TestT53Cache(t *testing.T) {
	e := newEnv(t, nil, mod("a", "v1.0.0", "MIT"), mod("b", "v1.0.0", "ISC"))
	for _, m := range []string{"a", "b"} {
		e.want(cli.ExitOK, "inspect", "example.org/"+m+"@v1.0.0", "--config", e.policy, "--bundle", "full", "--out", e.path(m))
	}
	e.want(cli.ExitOK, "cache", "status")
	e.want(cli.ExitOK, "cache", "pin", e.path("a"))
	_, digest, _ := strings.Cut(e.stderr.String(), "pinned ")
	digest, _, _ = strings.Cut(digest, ";")
	e.now = time.Now().Add(1000 * time.Hour)
	type result struct {
		Applied bool     `json:"applied"`
		Blobs   []string `json:"blobs"`
	}
	gc := func(args ...string) result {
		t.Helper()
		e.want(cli.ExitOK, append([]string{"cache", "gc", "--older-than", "720h", "--format", "json"}, args...)...)
		var r result
		if err := json.Unmarshal(e.stdout.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	dry, applied := gc(), gc("--apply")
	if dry.Applied || !applied.Applied || len(dry.Blobs) == 0 || !slices.Equal(dry.Blobs, applied.Blobs) {
		t.Errorf("dry run %+v, real run %+v", dry, applied)
	}
	e.srv.Close()
	e.want(cli.ExitOK, "inspect", "example.org/a@v1.0.0", "--config", e.policy, "--offline")
	e.want(cli.ExitIncomplete, "inspect", "example.org/b@v1.0.0", "--config", e.policy, "--offline")
	e.want(cli.ExitOK, "cache", "unpin", digest)
	e.want(cli.ExitUsage, "cache", "unpin", digest)
	if again := gc("--apply"); len(again.Blobs) == 0 {
		t.Error("nothing was removed after unpinning")
	}
}
