package capture

import (
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/testkit"
)

var Now = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func FixtureDir() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "testdata", "modules")
}

func Inspector(t testing.TB, cfg config.Config, tune ...func(*inspector.Options)) *inspector.Inspector {
	t.Helper()
	opts := inspector.Options{Config: cfg, CacheDir: t.TempDir(), Now: func() time.Time { return Now }, RetryBackoff: time.Millisecond}
	for _, f := range tune {
		f(&opts)
	}
	i, err := inspector.New(testkit.Context(t), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { i.Close() })
	return i
}

func Request(t testing.TB, f testkit.Fixture) inspector.Request {
	t.Helper()
	req := inspector.Request{Path: f.Module, Version: f.Version}
	if f.Expect.Error == "" {
		req.ZipPins, req.ModPins = f.Pins(t)
	}
	if f.Assertions != "" {
		req.Assertions = [][]byte{[]byte(f.Assertions)}
	}
	return req
}

func Run(t testing.TB, i *inspector.Inspector, req inspector.Request) *inspector.Result {
	t.Helper()
	res, err := i.Inspect(testkit.Context(t), req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func Fixture(t testing.TB, name string, tune ...func(*config.Config)) *inspector.Result {
	t.Helper()
	f := testkit.FixtureNamed(t, FixtureDir(), name)
	cfg := f.Config(f.Serve(t))
	for _, change := range tune {
		change(&cfg)
	}
	return Run(t, Inspector(t, cfg), Request(t, f))
}

func Reports(t testing.TB, names ...string) []*evidence.Report {
	t.Helper()
	var out []*evidence.Report
	for _, n := range names {
		out = append(out, Fixture(t, n).Report)
	}
	return out
}

func Bundle(t testing.TB, i *inspector.Inspector, profile evidence.Profile, results ...*inspector.Result) (string, *inspector.BundleInfo) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "evidence.bundle")
	info, err := i.WriteBundle(testkit.Context(t), path, results, nil, inspector.BundleOptions{Profile: profile})
	if err != nil {
		t.Fatal(err)
	}
	return path, info
}
