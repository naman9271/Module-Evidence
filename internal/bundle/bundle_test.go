package bundle_test

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/bundle"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/license"
	"github.com/naman9271/Module-Evidence/internal/testkit"
	"github.com/naman9271/Module-Evidence/internal/testkit/capture"
)

type member struct {
	name string
	data []byte
	kind byte
}

type sample struct {
	path   string
	digest string
	cfg    config.Config
	server *testkit.Server
	result *inspector.Result
}

func create(t testing.TB, fixture string, profile evidence.Profile, tune func(*config.Config)) sample {
	t.Helper()
	f := testkit.FixtureNamed(t, capture.FixtureDir(), fixture)
	srv := f.Serve(t)
	cfg := f.Config(srv)
	if tune != nil {
		tune(&cfg)
	}
	i := capture.Inspector(t, cfg)
	res := capture.Run(t, i, capture.Request(t, f))
	path, info := capture.Bundle(t, i, profile, res)
	return sample{path: path, digest: info.Digest, cfg: cfg, server: srv, result: res}
}

func members(t testing.TB, path string) []member {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []member
	r := tar.NewReader(bytes.NewReader(data))
	for {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, member{name: h.Name, data: body, kind: h.Typeflag})
	}
}

func pack(t testing.TB, list []member) string {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, m := range list {
		h := &tar.Header{Name: m.name, Mode: 0o644, Size: int64(len(m.data)), Typeflag: m.kind, Format: tar.FormatUSTAR, ModTime: time.Unix(0, 0)}
		if m.kind == tar.TypeSymlink {
			h.Linkname, h.Size = string(m.data), 0
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if m.kind != tar.TypeSymlink {
			if _, err := w.Write(m.data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "changed.bundle")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func verify(t testing.TB, s sample, path string, replay bool) (*evidence.BundleVerification, error) {
	t.Helper()
	return inspector.VerifyBundle(testkit.Context(t), path, inspector.VerifyOptions{Config: s.cfg, Replay: replay})
}

func TestT30FullReplayOffline(t *testing.T) {
	for _, fixture := range []string{"source-agreement", "two-licenses", "later-retraction", "spdx-or-expression", "no-license", "head-assertion", "manifest-differs"} {
		s := create(t, fixture, evidence.ProfileFull, nil)
		s.server.Close()
		s.server.ResetRequests()
		v, err := verify(t, s, s.path, true)
		if err != nil {
			t.Fatalf("%s: %v", fixture, err)
		}
		r := v.Reports[0]
		if !v.Passed || v.AchievedLevel != evidence.L2 || r.Replay != evidence.ReplayReproduced || r.ClaimsReproduced != len(s.result.Report.Claims) {
			t.Errorf("%s: %+v", fixture, v)
		}
		if n := len(s.server.Requests()); n != 0 {
			t.Errorf("%s: replay made %d requests", fixture, n)
		}
		data, err := evidence.Encode(v)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := evidence.DecodeBundleVerification(data); err != nil {
			t.Error(err)
		}
	}
}

func TestT31MinimalBundle(t *testing.T) {
	s := create(t, "root-mit", evidence.ProfileMinimal, nil)
	v, err := verify(t, s, s.path, false)
	if err != nil || !v.Passed || v.AchievedLevel != evidence.L0 || v.OfferedLevel != evidence.L0 {
		t.Fatalf("%+v %v", v, err)
	}
	v, err = verify(t, s, s.path, true)
	if err != nil || v.AchievedLevel != evidence.L0 || v.Reports[0].Replay != evidence.ReplayMissing {
		t.Errorf("%+v %v", v, err)
	}
	for _, m := range members(t, s.path) {
		if strings.HasPrefix(m.name, "blobs/") {
			t.Errorf("minimal bundle contains %s", m.name)
		}
	}
	s = create(t, "root-mit", evidence.ProfileMinimal, func(c *config.Config) { c.Export.IncludeLicenseText = true })
	if v, err = verify(t, s, s.path, true); err != nil || v.AchievedLevel != evidence.L1 {
		t.Errorf("%+v %v", v, err)
	}
}

func TestRejectedFilesAreNotBundled(t *testing.T) {
	s := create(t, "log-mismatch", evidence.ProfileFull, nil)
	v, err := verify(t, s, s.path, true)
	if err != nil || !v.Passed || v.AchievedLevel != evidence.L0 || v.BlobsVerified != 0 || v.Reports[0].Replay != evidence.ReplayMissing {
		t.Errorf("%+v %v", v, err)
	}
}

func TestT32Tampering(t *testing.T) {
	s := create(t, "source-agreement", evidence.ProfileFull, nil)
	original := members(t, s.path)
	flip := func(data []byte) []byte {
		out := bytes.Clone(data)
		out[len(out)/2] ^= 0x20
		return out
	}
	for n, m := range original {
		if m.name == "manifest.json" {
			continue
		}
		list := slices.Clone(original)
		list[n].data = flip(m.data)
		v, err := verify(t, s, pack(t, list), true)
		if err == nil && v.Passed {
			t.Errorf("change to %s was not noticed", m.name)
		}
		list = slices.Delete(slices.Clone(original), n, n+1)
		if v, err = verify(t, s, pack(t, list), true); err == nil && v.Passed {
			t.Errorf("removal of %s was not noticed", m.name)
		}
	}
	_, err := inspector.VerifyBundle(t.Context(), s.path, inspector.VerifyOptions{Config: s.cfg, ManifestPin: jsonx.Digest([]byte("other"))})
	if !errors.Is(err, inspector.ErrBundleTampered) {
		t.Errorf("wrong pin: %v", err)
	}
	v, err := inspector.VerifyBundle(t.Context(), s.path, inspector.VerifyOptions{Config: s.cfg, ManifestPin: s.digest})
	if err != nil || v.ManifestPin != "match" {
		t.Errorf("%+v %v", v, err)
	}
}

func rewrite(t *testing.T, s sample, change func(*evidence.Report)) (string, error) {
	t.Helper()
	list := members(t, s.path)
	at := slices.IndexFunc(list, func(m member) bool { return strings.HasPrefix(m.name, "reports/") })
	report := new(evidence.Report)
	if err := json.Unmarshal(list[at].data, report); err != nil {
		t.Fatal(err)
	}
	change(report)
	digest, err := evidence.SemanticDigest(report.Claims)
	if err != nil {
		t.Fatal(err)
	}
	report.SemanticDigest = digest
	data, err := evidence.Encode(report)
	if err != nil {
		t.Fatal(err)
	}
	_, invalid := evidence.DecodeReport(data)
	manifest := new(evidence.BundleManifest)
	if err := json.Unmarshal(list[0].data, manifest); err != nil {
		t.Fatal(err)
	}
	manifest.Reports[0].Digest, manifest.Reports[0].SizeBytes, manifest.Reports[0].SemanticDigest = jsonx.Digest(data), int64(len(data)), digest
	for i := range manifest.Attempts {
		manifest.Attempts[i].ReportDigest, manifest.Attempts[i].Status, manifest.Attempts[i].Reason = jsonx.Digest(data), report.Run.Completion, ""
	}
	list[at] = member{name: "reports/" + strings.TrimPrefix(jsonx.Digest(data), "sha256:") + ".json", data: data, kind: tar.TypeReg}
	if list[0].data, err = evidence.Encode(manifest); err != nil {
		t.Fatal(err)
	}
	return pack(t, list), invalid
}

func TestT32ConsistentlyRewrittenClaims(t *testing.T) {
	s := create(t, "root-mit", evidence.ProfileFull, nil)
	path, err := rewrite(t, s, func(report *evidence.Report) {
		for i, c := range report.Claims {
			if c.Predicate != evidence.PredicateLicenseDetected {
				continue
			}
			forged := c
			forged.Value.SPDXCandidates = []string{"0BSD"}
			id, err := evidence.ClaimID(report.Module, forged)
			if err != nil {
				t.Fatal(err)
			}
			for j := range report.Observations {
				if report.Observations[j].ClaimID == c.ID {
					report.Observations[j].ClaimID = id
				}
			}
			forged.ID = id
			report.Claims[i] = forged
		}
	})
	if err != nil {
		t.Fatalf("the forged report should be well formed: %v", err)
	}
	if v, err := verify(t, s, path, false); err != nil || !v.Passed || !slices.Contains(v.Limitations, "manifest_is_not_signed") {
		t.Errorf("an unsigned manifest cannot reveal this without replay, and the result must say so: %+v %v", v, err)
	}
	v, err := verify(t, s, path, true)
	if err != nil || v.Passed || v.Reports[0].Replay != evidence.ReplayMismatch || v.AchievedLevel != evidence.LevelNone {
		t.Errorf("replay did not notice a forged claim: %+v %v", v, err)
	}
}

const otherHash = "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func TestT32ReplayChecksTheWholeReport(t *testing.T) {
	oversized := func(c *config.Config) { c.License.MaxFileBytes = 1 << 10 }
	artifact := func(r *evidence.Report, kind evidence.ArtifactKind) *evidence.Artifact {
		return &r.Artifacts[slices.IndexFunc(r.Artifacts, func(a evidence.Artifact) bool { return a.Kind == kind })]
	}
	for name, c := range map[string]struct {
		tune   func(*config.Config)
		change func(*evidence.Report)
	}{
		"an incomplete report called complete": {oversized, func(r *evidence.Report) {
			r.Run.Completion, r.Run.IncompleteCause, r.Limitations = evidence.Complete, nil, []string{}
		}},
		"a limitation left out": {oversized, func(r *evidence.Report) { r.Limitations = []string{} }},
		"a better summary":      {oversized, func(r *evidence.Report) { r.Assurance.LicenseEvidence = "detected" }},
		"another hash for the zip": {nil, func(r *evidence.Report) {
			artifact(r, evidence.ArtifactZip).GoH1 = otherHash
			for i, v := range r.Verifications {
				if v.ArtifactID == artifact(r, evidence.ArtifactZip).ID && v.Actual != "" {
					r.Verifications[i].Expected, r.Verifications[i].Actual = otherHash, otherHash
				}
			}
		}},
		"no threshold":       {nil, func(r *evidence.Report) { setDetector(t, r, func(d *evidence.Detector) { d.MinCoverageBP = 0 }) }},
		"no file size limit": {nil, func(r *evidence.Report) { setDetector(t, r, func(d *evidence.Detector) { d.MaxFileBytes = 1 << 40 }) }},
	} {
		s := create(t, "root-mit", evidence.ProfileFull, c.tune)
		if v, err := verify(t, s, s.path, true); err != nil || !v.Passed || v.AchievedLevel != evidence.L2 {
			t.Fatalf("%s: the original is not accepted: %+v %v", name, v, err)
		}
		path, err := rewrite(t, s, c.change)
		if err != nil {
			t.Fatalf("%s: the changed report should be well formed: %v", name, err)
		}
		if v, err := verify(t, s, path, true); err != nil || v.Passed || v.Reports[0].Replay != evidence.ReplayMismatch {
			t.Errorf("%s was accepted: %+v %v", name, v, err)
		}
	}
}

func setDetector(t *testing.T, r *evidence.Report, change func(*evidence.Detector)) {
	t.Helper()
	d := &r.Run.Detector
	change(d)
	id, err := license.Config{
		Detector: d.ID, DetectorVersion: d.Version, CandidateRulesVersion: d.CandidateRulesVersion, HeaderScanVersion: d.HeaderScanVersion,
		SPDXListVersion: d.SPDXListVersion, MinCoverageBP: d.MinCoverageBP, MaxFileBytes: d.MaxFileBytes, MaxCandidates: d.MaxCandidates,
		SourceHeaders: d.SourceHeaders, MaxHeaderFiles: d.MaxHeaderFiles, HeaderBytes: d.HeaderBytes,
	}.Digest()
	if err != nil {
		t.Fatal(err)
	}
	d.ConfigDigest = id
}

func TestHashChecksNameWhatTheyChecked(t *testing.T) {
	s := create(t, "root-mit", evidence.ProfileFull, nil)
	each := func(check evidence.Check, change func(*evidence.Report, *evidence.Verification)) func(*evidence.Report) {
		return func(r *evidence.Report) {
			for i := range r.Verifications {
				if r.Verifications[i].Check == check {
					change(r, &r.Verifications[i])
				}
			}
		}
	}
	for name, change := range map[string]func(*evidence.Report){
		"no file": each(evidence.CheckSumDBZip, func(_ *evidence.Report, v *evidence.Verification) {
			v.ArtifactID, v.Expected, v.Actual = "", otherHash, otherHash
		}),
		"the wrong file": each(evidence.CheckSumDBZip, func(r *evidence.Report, v *evidence.Verification) {
			for _, a := range r.Artifacts {
				if a.Kind == evidence.ArtifactMod {
					v.ArtifactID, v.Expected, v.Actual = a.ID, a.GoH1, a.GoH1
				}
			}
		}),
		"a second zip": func(r *evidence.Report) {
			r.Artifacts = append(r.Artifacts, evidence.Artifact{ID: "sha256:" + strings.Repeat("a", 64), Kind: evidence.ArtifactZip, GoH1: otherHash, Disposition: evidence.DispositionStored})
		},
	} {
		path, invalid := rewrite(t, s, change)
		if invalid == nil {
			t.Errorf("%s: the report was accepted", name)
		}
		if v, err := verify(t, s, path, false); err == nil && v.Passed {
			t.Errorf("%s: the bundle was accepted", name)
		}
	}
}

func TestT33MalformedBundles(t *testing.T) {
	s := create(t, "root-mit", evidence.ProfileFull, nil)
	original := members(t, s.path)
	manifest := string(original[0].data)
	edit := func(old, new string) []member {
		if !strings.Contains(manifest, old) {
			t.Fatalf("manifest has no %q", old)
		}
		list := slices.Clone(original)
		list[0].data = []byte(strings.Replace(manifest, old, new, 1))
		return list
	}
	with := func(m member) []member { return append(slices.Clone(original), m) }
	swapped := slices.Clone(original)
	swapped[0], swapped[1] = swapped[1], swapped[0]
	for name, list := range map[string][]member{
		"empty":            {},
		"duplicate key":    edit(`"kind": "bundle_manifest"`, `"kind": "bundle_manifest", "kind": "bundle_manifest"`),
		"unknown field":    edit(`"kind": "bundle_manifest"`, `"kind": "bundle_manifest", "signed": true`),
		"future schema":    edit(`"schema_version": "0.1.0"`, `"schema_version": "1.0.0"`),
		"unlisted file":    with(member{name: "extra.txt", kind: tar.TypeReg}),
		"unlisted blob":    with(member{name: "blobs/sha256/" + strings.Repeat("a", 64), kind: tar.TypeReg}),
		"traversal":        with(member{name: "../outside", kind: tar.TypeReg}),
		"absolute path":    with(member{name: "/etc/outside", kind: tar.TypeReg}),
		"symbolic link":    with(member{name: "blobs/sha256/" + strings.Repeat("b", 64), data: []byte("/etc/passwd"), kind: tar.TypeSymlink}),
		"repeated file":    with(original[len(original)-1]),
		"manifest is late": swapped,
		"no manifest":      original[1:],
		"other level":      edit(`"replay_level": "L2"`, `"replay_level": "L3"`),
	} {
		if v, err := verify(t, s, pack(t, list), true); err == nil && v.Passed {
			t.Errorf("%s was accepted", name)
		}
	}
	junk := filepath.Join(t.TempDir(), "junk")
	if err := os.WriteFile(junk, []byte(strings.Repeat("junk", 1000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verify(t, s, junk, false); !errors.Is(err, inspector.ErrBundleInvalid) {
		t.Errorf("junk file: %v", err)
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range [][]byte{data[:len(data)/2], append(bytes.Clone(data), []byte("trailing data")...)} {
		if err := os.WriteFile(junk, change, 0o600); err != nil {
			t.Fatal(err)
		}
		if v, err := verify(t, s, junk, true); err == nil && v.Passed {
			t.Error("a truncated or extended file was accepted")
		}
	}
}

func sparseEntry(t *testing.T, name string, size int64) []byte {
	t.Helper()
	record := func(key, value string) string {
		n := len(key) + len(value) + 3
		for n != len(fmt.Sprintf("%d %s=%s\n", n, key, value)) {
			n = len(fmt.Sprintf("%d %s=%s\n", n, key, value))
		}
		return fmt.Sprintf("%d %s=%s\n", n, key, value)
	}
	extended := record("GNU.sparse.major", "1") + record("GNU.sparse.minor", "0") + record("GNU.sparse.name", name) + record("GNU.sparse.realsize", strconv.FormatInt(size, 10))
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	content := make([]byte, 512)
	copy(content, fmt.Sprintf("1\n%d\n0\n", size))
	for _, m := range []member{{name: "PaxHeaders/x", data: []byte(extended)}, {name: "GNUSparseFile/x", data: content}} {
		if err := w.WriteHeader(&tar.Header{Name: m.name, Mode: 0o644, Size: int64(len(m.data)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(m.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	raw[156] = tar.TypeXHeader
	copy(raw[148:156], "        ")
	sum := 0
	for _, b := range raw[:512] {
		sum += int(b)
	}
	copy(raw[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return raw
}

func TestSparseEntriesAreRefused(t *testing.T) {
	const size = 1 << 20
	s := create(t, "root-mit", evidence.ProfileFull, nil)
	list := members(t, s.path)
	manifest := new(evidence.BundleManifest)
	if err := json.Unmarshal(list[0].data, manifest); err != nil {
		t.Fatal(err)
	}
	digest := jsonx.Digest(make([]byte, size))
	manifest.Blobs = append(manifest.Blobs, evidence.ManifestBlob{Digest: digest, SizeBytes: size, MediaType: "text/plain", Roles: []evidence.ArtifactKind{evidence.ArtifactFile}, Required: true, Embedded: true})
	var err error
	if list[0].data, err = evidence.Encode(manifest); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(pack(t, list))
	if err != nil {
		t.Fatal(err)
	}
	extra := sparseEntry(t, "blobs/sha256/"+strings.TrimPrefix(digest, "sha256:"), size)
	r := tar.NewReader(bytes.NewReader(extra))
	if h, err := r.Next(); err != nil || h.Size != size || h.Typeflag != tar.TypeReg {
		t.Fatalf("the test entry is not a sparse file: %+v %v", h, err)
	}
	path := filepath.Join(t.TempDir(), "sparse.bundle")
	end := (len(bytes.TrimRight(data, "\x00")) + 511) / 512 * 512
	if err := os.WriteFile(path, append(bytes.Clone(data[:end]), extra...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verify(t, s, path, false); !errors.Is(err, inspector.ErrBundleInvalid) || !strings.Contains(err.Error(), "sparse") {
		t.Errorf("%v", err)
	}
}

func TestTotalSizeLimit(t *testing.T) {
	s := create(t, "root-mit", evidence.ProfileFull, nil)
	if _, err := bundle.Open(s.path, 100); !errors.Is(err, bundle.ErrLimit) {
		t.Errorf("%v, want ErrLimit", err)
	}
}

func TestBundleIsDeterministic(t *testing.T) {
	f := testkit.FixtureNamed(t, capture.FixtureDir(), "source-agreement")
	i := capture.Inspector(t, f.Config(f.Serve(t)))
	res := capture.Run(t, i, capture.Request(t, f))
	a, first := capture.Bundle(t, i, evidence.ProfileFull, res)
	b, second := capture.Bundle(t, i, evidence.ProfileFull, res)
	x, err := os.ReadFile(a)
	if err != nil {
		t.Fatal(err)
	}
	y, err := os.ReadFile(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(x, y) || first.Digest != second.Digest {
		t.Error("the same evidence gives different bundles")
	}
	dir := filepath.Join(t.TempDir(), "dir")
	info, err := i.WriteBundle(t.Context(), dir, []*inspector.Result{res}, nil, inspector.BundleOptions{Profile: evidence.ProfileFull, Directory: true})
	if err != nil || info.Digest != first.Digest {
		t.Fatalf("%+v %v", info, err)
	}
	v, err := inspector.VerifyBundle(t.Context(), dir, inspector.VerifyOptions{Config: f.Config(f.Serve(t)), Replay: true})
	if err != nil || !v.Passed || v.AchievedLevel != evidence.L2 {
		t.Errorf("%+v %v", v, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "extra"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := inspector.VerifyBundle(t.Context(), dir, inspector.VerifyOptions{Config: config.Default()}); err == nil && v.Passed {
		t.Error("an extra file in a bundle directory was accepted")
	}
	if _, err := i.WriteBundle(t.Context(), a, []*inspector.Result{res}, nil, inspector.BundleOptions{}); !errors.Is(err, os.ErrExist) {
		t.Errorf("existing bundle was replaced: %v", err)
	}
}

func TestT56ProofInBundle(t *testing.T) {
	proof := func(c *config.Config) { c.Sources.SumDBProof = true }
	s := create(t, "root-mit", evidence.ProfileFull, proof)
	s.server.Close()
	v, err := verify(t, s, s.path, true)
	if err != nil || v.AchievedLevel != evidence.L3 || v.Reports[0].LogProof != evidence.ProofVerified {
		t.Fatalf("%+v %v", v, err)
	}
	if !slices.Contains(v.Limitations, "checksum_log_proof_check_is_experimental") {
		t.Errorf("%v", v.Limitations)
	}
	other := testkit.New(t)
	s.cfg.Verification.SumDB.Keys = []string{other.Key}
	v, err = verify(t, s, s.path, true)
	if err != nil || v.Passed || v.AchievedLevel == evidence.L3 || v.Reports[0].LogProof != evidence.ProofFailed {
		t.Errorf("a proof verified with an unrelated key: %+v %v", v, err)
	}
	if v, err = verify(t, s, s.path, false); err != nil || v.Reports[0].LogProof == evidence.ProofVerified {
		t.Errorf("an unchecked proof is reported as verified: %+v %v", v, err)
	}
}

func FuzzOpen(f *testing.F) {
	s := create(f, "root-mit", evidence.ProfileMinimal, nil)
	data, err := os.ReadFile(s.path)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "b")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		b, err := bundle.Open(path, 1<<20)
		if err != nil {
			return
		}
		defer b.Close()
		if _, err := bundle.Verify(t.Context(), b, bundle.VerifyOptions{}); err != nil {
			t.Fatal(err)
		}
	})
}
