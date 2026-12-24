package sumdb_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	modsumdb "golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"

	"github.com/naman9271/Module-Evidence/internal/egress"
	"github.com/naman9271/Module-Evidence/internal/fetch"
	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/integrity/sumdb"
	"github.com/naman9271/Module-Evidence/internal/testkit"
)

var ref = identity.Ref{Path: "example.test/m", Version: "v1.0.0"}

func client(t *testing.T, srv *testkit.Server, keys ...string) (*sumdb.Client, sumdb.TrustRoot, string) {
	t.Helper()
	if keys == nil {
		keys = []string{srv.Key}
	}
	root := sumdb.TrustRoot{Name: testkit.LogName, URL: srv.URL + "/sumdb", Keys: keys}
	f := fetch.New(fetch.Options{Policy: &egress.Policy{LocalHosts: []string{srv.Host()}}, Attempts: 2, PerHost: 8, RequestsPerSecond: 10000, BaseBackoff: time.Millisecond})
	t.Cleanup(f.Close)
	dir := t.TempDir()
	c, err := sumdb.New(t.Context(), sumdb.Config{Root: root, Fetch: f, CacheDir: dir, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return c, root, dir
}

func served(t *testing.T) *testkit.Server {
	srv := testkit.New(t)
	for i := range 20 {
		srv.Add(testkit.Module{Path: fmt.Sprintf("example.test/filler%d", i), Version: "v1.0.0", Files: map[string]string{"a.go": "package a\n"}})
	}
	srv.Add(testkit.Module{Path: ref.Path, Version: ref.Version, Files: map[string]string{"go.mod": "module example.test/m\n"}})
	return srv
}

func otherKey(t *testing.T, name string) string {
	t.Helper()
	_, vkey, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		t.Fatal(err)
	}
	return vkey
}

func TestT12Lookup(t *testing.T) {
	srv := served(t)
	c, root, _ := client(t, srv)
	rec := c.Lookup(ref)
	if rec.Status != sumdb.Verified || rec.Zip == "" || rec.Mod == "" || rec.Zip == rec.Mod {
		t.Fatalf("%+v", rec)
	}
	if rec.Checkpoint == nil || rec.Checkpoint.TreeSize != 1 || len(rec.VerifiedBy) != 1 || rec.VerifiedBy[0] != root.KeyIDs()[0] {
		t.Errorf("no trust context: %+v %v", rec.Checkpoint, rec.VerifiedBy)
	}
	if missing := c.Lookup(identity.Ref{Path: "example.test/absent", Version: "v1.0.0"}); missing.Status != sumdb.Unavailable || missing.Outcome != fetch.NotFound {
		t.Errorf("%+v", missing)
	}
}

func TestT13WrongKey(t *testing.T) {
	srv := served(t)
	c, _, _ := client(t, srv, otherKey(t, testkit.LogName))
	if rec := c.Lookup(ref); rec.Status != sumdb.AuthenticationFailed || rec.VerifiedBy != nil {
		t.Errorf("%+v", rec)
	}
	both, _, _ := client(t, srv, srv.Key, otherKey(t, testkit.LogName))
	if rec := both.Lookup(ref); rec.Status != sumdb.AuthenticationFailed {
		t.Errorf("a missing second signature was accepted: %+v", rec)
	}
}

func TestT13MalformedLookup(t *testing.T) {
	for name, body := range map[string]string{
		"empty": "", "html": "<html>hi</html>", "unsigned": "1\nexample.test/m v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nexample.test/m v1.0.0/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\ngo.sum database tree\n1\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
	} {
		srv := served(t)
		srv.Handle("/sumdb/lookup/example.test/m@v1.0.0", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) })
		c, _, _ := client(t, srv)
		if rec := c.Lookup(ref); rec.Status != sumdb.AuthenticationFailed || rec.Zip != "" {
			t.Errorf("%s: %+v", name, rec)
		}
	}
}

func TestT14Unavailable(t *testing.T) {
	srv := served(t)
	srv.Handle("/sumdb/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	c, _, _ := client(t, srv)
	if rec := c.Lookup(ref); rec.Status != sumdb.Unavailable || rec.Outcome != fetch.ServerError {
		t.Errorf("%+v", rec)
	}
}

func TestPoisonedCacheIsNotTrusted(t *testing.T) {
	srv := served(t)
	c, root, dir := client(t, srv)
	if rec := c.Lookup(ref); rec.Status != sumdb.Verified {
		t.Fatalf("%+v", rec)
	}
	changed := 0
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.Contains(p, "lookup") {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		changed++
		return os.WriteFile(p, []byte(strings.Replace(string(data), "h1:", "h1:A", 1)), 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	if changed == 0 {
		t.Skip("lookups are not cached on disk")
	}
	f := fetch.New(fetch.Options{Policy: &egress.Policy{LocalHosts: []string{srv.Host()}}, RequestsPerSecond: 1000})
	defer f.Close()
	again, err := sumdb.New(t.Context(), sumdb.Config{Root: root, Fetch: f, CacheDir: dir, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if rec := again.Lookup(ref); rec.Status == sumdb.Verified && strings.HasPrefix(rec.Zip, "h1:AA") {
		t.Errorf("a changed cache entry was accepted: %+v", rec)
	}
}

func TestT56ProofNeedsTheRightKey(t *testing.T) {
	srv := served(t)
	c, root, _ := client(t, srv)
	for i := range 20 {
		c.Lookup(identity.Ref{Path: fmt.Sprintf("example.test/filler%d", i), Version: "v1.0.0"})
	}
	rec := c.LookupWithProof(t.Context(), ref)
	if rec.Status != sumdb.Verified || len(rec.Proof) == 0 {
		t.Fatalf("%+v", rec)
	}
	proof, err := sumdb.DecodeProof(sumdb.EncodeProof(rec.Proof))
	if err != nil {
		t.Fatal(err)
	}
	ok, err := sumdb.VerifyProof(root, ref, proof)
	if err != nil || ok.Status != sumdb.Verified || ok.Zip != rec.Zip || ok.Mod != rec.Mod || ok.Checkpoint.TreeSize != rec.Checkpoint.TreeSize {
		t.Fatalf("%+v %v", ok, err)
	}
	wrong := root
	wrong.Keys = []string{otherKey(t, testkit.LogName)}
	if bad, err := sumdb.VerifyProof(wrong, ref, proof); err == nil && bad.Status == sumdb.Verified {
		t.Errorf("proof verifies with an unrelated key: %+v", bad)
	}
	if bad, err := sumdb.VerifyProof(root, identity.Ref{Path: "example.test/filler1", Version: "v1.0.0"}, proof); err == nil && bad.Status == sumdb.Verified {
		t.Errorf("proof verifies for another module: %+v", bad)
	}
	for i := range proof {
		tampered := make([]sumdb.Proof, len(proof))
		copy(tampered, proof)
		data := []byte(string(proof[i].Data))
		if len(data) == 0 {
			continue
		}
		data[len(data)/2] ^= 1
		tampered[i].Data = data
		if bad, err := sumdb.VerifyProof(root, ref, tampered); err == nil && bad.Status == sumdb.Verified && (bad.Zip != rec.Zip || bad.Mod != rec.Mod) {
			t.Errorf("a changed %s was accepted with other hashes", proof[i].Path)
		}
	}
	if bad, err := sumdb.VerifyProof(root, ref, proof[1:]); err == nil && bad.Status == sumdb.Verified && len(proof) > 2 {
		t.Logf("proof verifies without %s", proof[0].Path)
	}
}

func TestDecodeProofRejectsBadDocuments(t *testing.T) {
	for _, bad := range []string{"", "{}", `{"format":"x","files":[]}`, `[]`} {
		if _, err := sumdb.DecodeProof([]byte(bad)); err == nil {
			t.Errorf("DecodeProof(%q) succeeded", bad)
		}
	}
}

func TestPublicTrustRoot(t *testing.T) {
	root := sumdb.PublicTrustRoot()
	if ids := root.KeyIDs(); len(ids) != 2 || ids[0] != "sum.golang.org+033de0ae" || ids[1] != "sum.golang.org+c987407f" {
		t.Errorf("%v", ids)
	}
	f := fetch.New(fetch.Options{Policy: &egress.Policy{Offline: true}})
	defer f.Close()
	if _, err := sumdb.New(t.Context(), sumdb.Config{Root: root, Fetch: f, CacheDir: t.TempDir()}); err != nil {
		t.Errorf("the public trust root cannot be used: %v", err)
	}
	for _, bad := range []sumdb.TrustRoot{{Name: "x", URL: "https://x"}, {Name: "x", URL: "https://x", Keys: []string{"nonsense"}}, {Name: "x", URL: "https://x", Keys: []string{otherKey(t, "y")}}} {
		if _, err := sumdb.New(t.Context(), sumdb.Config{Root: bad, Fetch: f, CacheDir: t.TempDir()}); err == nil {
			t.Errorf("trust root %+v accepted", bad)
		}
	}
}

func TestSplitHistoryIsRejected(t *testing.T) {
	signer, key, err := note.GenerateKey(rand.Reader, testkit.LogName)
	if err != nil {
		t.Fatal(err)
	}
	log := func(hash string) http.Handler {
		return modsumdb.NewServer(modsumdb.NewTestServer(signer, func(path, version string) ([]byte, error) {
			h1 := "h1:" + strings.Repeat(hash, 43) + "="
			return fmt.Appendf(nil, "%s %s %s\n%s %s/go.mod %s\n", path, version, h1, path, version, h1), nil
		}))
	}
	type lookup func(*sumdb.Client, context.Context, identity.Ref) sumdb.Record
	plain := func(c *sumdb.Client, _ context.Context, r identity.Ref) sumdb.Record { return c.Lookup(r) }
	proven := (*sumdb.Client).LookupWithProof
	for name, calls := range map[string][2]lookup{"proof then proof": {proven, proven}, "plain then proof": {plain, proven}, "proof then plain": {proven, plain}} {
		current := log("A")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { current.ServeHTTP(w, r) }))
		dir := t.TempDir()
		run := func(call lookup, r identity.Ref) sumdb.Record {
			f := fetch.New(fetch.Options{Policy: &egress.Policy{LocalHosts: []string{srv.Listener.Addr().String()}}, RequestsPerSecond: 10000})
			defer f.Close()
			root := sumdb.TrustRoot{Name: testkit.LogName, URL: srv.URL, Keys: []string{key}}
			c, err := sumdb.New(t.Context(), sumdb.Config{Root: root, Fetch: f, CacheDir: dir, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			return call(c, t.Context(), r)
		}
		if rec := run(calls[0], ref); rec.Status != sumdb.Verified {
			t.Fatalf("%s: %+v", name, rec)
		}
		if rec := run(calls[1], identity.Ref{Path: "example.test/second", Version: "v1.0.0"}); rec.Status != sumdb.Verified {
			t.Errorf("%s: a log that only grew was refused: %+v", name, rec)
		}
		current = log("B")
		rec := run(calls[1], identity.Ref{Path: "example.test/other", Version: "v1.0.0"})
		if rec.Status != sumdb.AuthenticationFailed || len(rec.Proof) != 0 {
			t.Errorf("%s: a second history was accepted: %+v", name, rec)
		}
		srv.Close()
	}
}

func TestUnusableCacheIsNotAnAuthenticationFailure(t *testing.T) {
	srv := served(t)
	c, _, dir := client(t, srv)
	if err := os.MkdirAll(filepath.Join(dir, testkit.LogName, "latest"), 0o700); err != nil {
		t.Fatal(err)
	}
	rec := c.Lookup(ref)
	if rec.Status != sumdb.Unavailable || rec.Outcome != sumdb.LocalError || strings.Contains(rec.Reason, dir) {
		t.Errorf("%+v", rec)
	}
}
