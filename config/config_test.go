package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/naman9271/Module-Evidence/config"
)

func TestDefaultsAreSafe(t *testing.T) {
	c := config.Default()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !c.Network.PublicOnly || c.Export.Telemetry || c.Export.IncludeSourceArchives || c.Export.IncludeLicenseText || !c.Export.RedactLocalPaths || !c.Verification.FailOnHashMismatch {
		t.Errorf("%+v", c)
	}
	if c.Network.UserAgent != "" && strings.Contains(c.Network.UserAgent, "@") {
		t.Error("user agent names a person")
	}
	if err := config.Strict().Validate(); err != nil {
		t.Error(err)
	}
}

func TestParse(t *testing.T) {
	c, err := config.Parse([]byte("version: 1\nname: team\nlicense:\n  unknown: fail\nnetwork:\n  private_patterns: [corp.example/*]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "team" || c.License.Unknown != config.Fail || c.Limits != config.Default().Limits || !slices.Equal(c.Network.PrivatePatterns, []string{"corp.example/*"}) {
		t.Errorf("%+v", c)
	}
	for name, bad := range map[string]string{
		"empty":            "",
		"no version":       "name: x\n",
		"future version":   "version: 2\n",
		"unknown field":    "version: 1\nlicence: {}\n",
		"unknown nested":   "version: 1\nlicense:\n  unknwon: fail\n",
		"duplicate key":    "version: 1\nversion: 1\n",
		"two documents":    "version: 1\n---\nversion: 1\n",
		"bad action":       "version: 1\nlicense:\n  unknown: explode\n",
		"telemetry":        "version: 1\nexport:\n  telemetry: true\n",
		"local paths":      "version: 1\nexport:\n  redact_local_paths: false\n",
		"not public only":  "version: 1\nnetwork:\n  public_only: false\n",
		"credentials":      "version: 1\nnetwork:\n  proxy_url: https://user:secret@example.org\n",
		"file url":         "version: 1\nnetwork:\n  proxy_url: file:///tmp\n",
		"zero workers":     "version: 1\nnetwork:\n  workers: 0\n",
		"many workers":     "version: 1\nnetwork:\n  workers: 65\n",
		"zip limit":        "version: 1\nlimits:\n  max_zip_bytes: 999999999999\n",
		"other detector":   "version: 1\nlicense:\n  detector: magic\n",
		"header injection": "version: 1\nnetwork:\n  user_agent: \"a\\r\\nX: y\"\n",
		"proof alone":      "version: 1\nsources:\n  sumdb: false\n  sumdb_proof: true\n",
		"root without key": "version: 1\nverification:\n  sumdb:\n    name: x\n    url: https://x\n",
		"host with path":   "version: 1\nnetwork:\n  allowed_hosts: [example.org/x]\n",
		"pattern list":     "version: 1\nnetwork:\n  private_patterns: [\"a,b\"]\n",
	} {
		if _, err := config.Parse([]byte(bad)); !errors.Is(err, config.ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

func TestExceptionsNeedAnOwnerAndAnEnd(t *testing.T) {
	full := config.Exception{Match: &config.Match{Rule: "license.unknown", Module: "example.org/m"}, Reason: "checked by hand", Owner: "team", Created: "2026-01-01", Expires: "2026-02-01"}
	for name, change := range map[string]func(*config.Exception){
		"no reason":  func(e *config.Exception) { e.Reason = "" },
		"no owner":   func(e *config.Exception) { e.Owner = "" },
		"no expiry":  func(e *config.Exception) { e.Expires = "" },
		"no created": func(e *config.Exception) { e.Created = "" },
		"backwards":  func(e *config.Exception) { e.Expires = "2025-12-31" },
		"no target":  func(e *config.Exception) { e.Match = nil },
		"two targets": func(e *config.Exception) {
			e.Finding = "sha256:" + strings.Repeat("a", 64)
		},
		"no module": func(e *config.Exception) { e.Match = &config.Match{Rule: "license.unknown"} },
	} {
		c := config.Default()
		e := full
		change(&e)
		c.Exceptions = []config.Exception{e}
		if c.Validate() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	c := config.Default()
	c.Exceptions = []config.Exception{full}
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}

func TestT48ExpiryDate(t *testing.T) {
	e := config.Exception{Expires: "2026-02-01"}
	if e.Expired(time.Date(2026, 2, 1, 23, 59, 59, 0, time.UTC)) {
		t.Error("expired on its last day")
	}
	if !e.Expired(time.Date(2026, 2, 2, 0, 0, 0, 0, time.UTC)) || !(config.Exception{Expires: "never"}).Expired(time.Time{}) {
		t.Error("did not expire")
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(path); err != nil {
		t.Error(err)
	}
	if _, err := config.Load(path + ".absent"); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("%v", err)
	}
	if err := os.WriteFile(path, []byte("version: 1\n#"+strings.Repeat("x", 4<<20)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(path); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("large file: %v", err)
	}
}

func TestT16GoPrivacyVariables(t *testing.T) {
	file := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(file, []byte("GOPRIVATE=from.file/*\nGONOSUMDB=nosum.file\nGOPROXY=https://ignored\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := config.Default()
	err := c.ApplyGoPrivacy(func(name string) string {
		return map[string]string{"GOENV": file, "GONOPROXY": "corp.example, none,other.example"}[name]
	})
	if err != nil || !slices.Equal(c.Network.PrivatePatterns, []string{"corp.example", "from.file/*", "other.example"}) || !slices.Equal(c.Network.NoSumDBPatterns, []string{"nosum.file"}) {
		t.Errorf("%v %v %v", err, c.Network.PrivatePatterns, c.Network.NoSumDBPatterns)
	}
	c = config.Default()
	err = c.ApplyGoPrivacy(func(name string) string { return map[string]string{"GOENV": "off"}[name] })
	if err != nil || len(c.Network.PrivatePatterns) != 0 {
		t.Errorf("%v", c.Network.PrivatePatterns)
	}
}

func TestT16PrivacySettingsAreNeverDroppedSilently(t *testing.T) {
	dir := t.TempDir()
	long := filepath.Join(dir, "long")
	if err := os.WriteFile(long, []byte("GOFLAGS="+strings.Repeat("x", 100_000)+"\r\nGOPRIVATE=corp.example\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := func(values map[string]string) func(string) string {
		return func(name string) string { return values[name] }
	}
	c := config.Default()
	if err := c.ApplyGoPrivacy(env(map[string]string{"GOENV": long})); err != nil || !slices.Equal(c.Network.PrivatePatterns, []string{"corp.example"}) {
		t.Errorf("a long line hid GOPRIVATE: %v %v", err, c.Network.PrivatePatterns)
	}
	c = config.Default()
	if err := c.ApplyGoPrivacy(env(map[string]string{"GOENV": dir})); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("unreadable go env file: %v", err)
	}
	c = config.Default()
	if err := c.ApplyGoPrivacy(env(map[string]string{"GOENV": filepath.Join(dir, "none")})); err != nil {
		t.Errorf("missing go env file: %v", err)
	}
	for _, p := range []string{"corp.example/[a-", "corp.example/[", "corp.example/a\\", "https://corp.example", "/home/me/src"} {
		c := config.Default()
		if err := c.ApplyGoPrivacy(env(map[string]string{"GOENV": "off", "GOPRIVATE": p})); err != nil {
			t.Fatal(err)
		}
		if err := c.Validate(); !errors.Is(err, config.ErrInvalid) {
			t.Errorf("pattern %q was accepted: %v", p, err)
		}
	}
}

func TestDigestFollowsContent(t *testing.T) {
	a, err := config.Default().Digest()
	if err != nil {
		t.Fatal(err)
	}
	c := config.Default()
	c.License.Unknown = config.Fail
	b, err := c.Digest()
	if err != nil || a == b {
		t.Errorf("%s %s %v", a, b, err)
	}
	c = config.Default()
	c.Network.LocalHosts = []string{}
	c.Exceptions = []config.Exception{}
	if b, err = c.Digest(); err != nil || a != b {
		t.Errorf("an empty list changes the digest: %s %s %v", a, b, err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("version: 1\nname: x\n"))
	f.Add([]byte("version: 1\nnetwork: {workers: 3}\nexceptions: []\n"))
	f.Add([]byte("a: &a [*a]\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := config.Parse(data)
		if err != nil {
			return
		}
		if err := c.Validate(); err != nil {
			t.Fatalf("parsed configuration does not validate: %v", err)
		}
	})
}
