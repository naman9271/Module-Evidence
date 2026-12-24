package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	modzip "golang.org/x/mod/zip"

	"github.com/naman9271/Module-Evidence/internal/acquire/depsdev"
	"github.com/naman9271/Module-Evidence/internal/egress"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/license"
	"github.com/naman9271/Module-Evidence/internal/store"
)

const (
	Version        = 1
	maxConfigBytes = 1 << 20
	DefaultProxy   = "https://proxy.golang.org"
	DateLayout     = "2006-01-02"
)

var ErrInvalid = errors.New("invalid configuration")

type Action string

const (
	Ignore     Action = "ignore"
	ReportOnly Action = "report"
	Review     Action = "review"
	Fail       Action = "fail"
)

type Config struct {
	Version      int          `yaml:"version" json:"version"`
	Name         string       `yaml:"name" json:"name"`
	Network      Network      `yaml:"network" json:"network"`
	Sources      Sources      `yaml:"sources" json:"sources"`
	Limits       Limits       `yaml:"limits" json:"limits"`
	Verification Verification `yaml:"verification" json:"verification"`
	License      License      `yaml:"license" json:"license"`
	Lifecycle    Lifecycle    `yaml:"lifecycle" json:"lifecycle"`
	Export       Export       `yaml:"export" json:"export"`
	Exceptions   []Exception  `yaml:"exceptions" json:"exceptions"`
}

type Network struct {
	PublicOnly               bool     `yaml:"public_only" json:"public_only"`
	ProxyURL                 string   `yaml:"proxy_url" json:"proxy_url"`
	DepsDevURL               string   `yaml:"deps_dev_url" json:"deps_dev_url"`
	AllowedHosts             []string `yaml:"allowed_hosts" json:"allowed_hosts"`
	RedirectHosts            []string `yaml:"redirect_hosts" json:"redirect_hosts"`
	LocalHosts               []string `yaml:"local_hosts" json:"local_hosts"`
	PrivatePatterns          []string `yaml:"private_patterns" json:"private_patterns"`
	NoSumDBPatterns          []string `yaml:"no_sumdb_patterns" json:"no_sumdb_patterns"`
	Workers                  int      `yaml:"workers" json:"workers"`
	ConnectionsPerHost       int      `yaml:"connections_per_host" json:"connections_per_host"`
	RequestsPerSecondPerHost int      `yaml:"requests_per_second_per_host" json:"requests_per_second_per_host"`
	Attempts                 int      `yaml:"attempts" json:"attempts"`
	TimeoutSeconds           int      `yaml:"timeout_seconds" json:"timeout_seconds"`
	ArchiveTimeoutSeconds    int      `yaml:"archive_timeout_seconds" json:"archive_timeout_seconds"`
	UserAgent                string   `yaml:"user_agent" json:"user_agent"`
}

type Sources struct {
	SumDB      bool `yaml:"sumdb" json:"sumdb"`
	SumDBProof bool `yaml:"sumdb_proof" json:"sumdb_proof"`
	DepsDev    bool `yaml:"deps_dev" json:"deps_dev"`
	Lifecycle  bool `yaml:"lifecycle" json:"lifecycle"`
}

type Limits struct {
	MaxZipBytes          int64 `yaml:"max_zip_bytes" json:"max_zip_bytes"`
	MaxUncompressedBytes int64 `yaml:"max_uncompressed_bytes" json:"max_uncompressed_bytes"`
	MaxZipEntries        int   `yaml:"max_zip_entries" json:"max_zip_entries"`
	MaxMetadataBytes     int64 `yaml:"max_metadata_bytes" json:"max_metadata_bytes"`
	CacheBytes           int64 `yaml:"cache_bytes" json:"cache_bytes"`
}

type TrustRoot struct {
	Name string   `yaml:"name" json:"name"`
	URL  string   `yaml:"url" json:"url"`
	Keys []string `yaml:"keys" json:"keys"`
}

type Verification struct {
	RequireAuthenticatedPublicSumDB bool       `yaml:"require_authenticated_public_sumdb" json:"require_authenticated_public_sumdb"`
	FailOnHashMismatch              bool       `yaml:"fail_on_hash_mismatch" json:"fail_on_hash_mismatch"`
	RequireCompleteCollection       bool       `yaml:"require_complete_collection" json:"require_complete_collection"`
	RequireOfflineReplay            bool       `yaml:"require_offline_replay" json:"require_offline_replay"`
	ManifestMismatch                Action     `yaml:"manifest_mismatch" json:"manifest_mismatch"`
	SumDB                           *TrustRoot `yaml:"sumdb" json:"sumdb,omitempty"`
}

type License struct {
	Detector              string `yaml:"detector" json:"detector"`
	MinCoveragePercent    int    `yaml:"min_coverage_percent" json:"min_coverage_percent"`
	MaxFileBytes          int64  `yaml:"max_file_bytes" json:"max_file_bytes"`
	MaxCandidates         int    `yaml:"max_candidates" json:"max_candidates"`
	SourceHeaders         bool   `yaml:"source_headers" json:"source_headers"`
	Unknown               Action `yaml:"unknown" json:"unknown"`
	SameScopeDisagreement Action `yaml:"same_scope_disagreement" json:"same_scope_disagreement"`
	MissingNotice         Action `yaml:"missing_notice" json:"missing_notice"`
}

type Lifecycle struct {
	Retracted  Action `yaml:"retracted" json:"retracted"`
	Deprecated Action `yaml:"deprecated" json:"deprecated"`
}

type Export struct {
	IncludeSourceArchives bool `yaml:"include_source_archives" json:"include_source_archives"`
	IncludeLicenseText    bool `yaml:"include_license_text" json:"include_license_text"`
	RedactLocalPaths      bool `yaml:"redact_local_paths" json:"redact_local_paths"`
	Telemetry             bool `yaml:"telemetry" json:"telemetry"`
}

type Match struct {
	Rule    string `yaml:"rule" json:"rule"`
	Module  string `yaml:"module" json:"module"`
	Version string `yaml:"version" json:"version"`
	Scope   string `yaml:"scope" json:"scope"`
}

type Exception struct {
	Finding string `yaml:"finding" json:"finding"`
	Match   *Match `yaml:"match" json:"match,omitempty"`
	Reason  string `yaml:"reason" json:"reason"`
	Owner   string `yaml:"owner" json:"owner"`
	Created string `yaml:"created" json:"created"`
	Expires string `yaml:"expires" json:"expires"`
}

func DetectorName() string {
	return license.DetectorID + "@" + license.DetectorVersion
}

func Default() Config {
	detector := license.DefaultConfig()
	return Config{
		Version: Version,
		Name:    "default-v1",
		Network: Network{
			PublicOnly:               true,
			ProxyURL:                 DefaultProxy,
			DepsDevURL:               depsdev.DefaultURL,
			AllowedHosts:             []string{"proxy.golang.org", "sum.golang.org", "api.deps.dev"},
			RedirectHosts:            []string{"storage.googleapis.com"},
			Workers:                  4,
			ConnectionsPerHost:       2,
			RequestsPerSecondPerHost: 2,
			Attempts:                 3,
			TimeoutSeconds:           30,
			ArchiveTimeoutSeconds:    120,
		},
		Sources: Sources{SumDB: true},
		Limits: Limits{
			MaxZipBytes:          100 << 20,
			MaxUncompressedBytes: 250 << 20,
			MaxZipEntries:        100_000,
			MaxMetadataBytes:     4 << 20,
			CacheBytes:           store.DefaultQuota,
		},
		Verification: Verification{
			FailOnHashMismatch:        true,
			RequireCompleteCollection: true,
			ManifestMismatch:          Review,
		},
		License: License{
			Detector:              DetectorName(),
			MinCoveragePercent:    detector.MinCoverageBP / 100,
			MaxFileBytes:          detector.MaxFileBytes,
			MaxCandidates:         detector.MaxCandidates,
			SourceHeaders:         detector.SourceHeaders,
			Unknown:               Review,
			SameScopeDisagreement: Review,
			MissingNotice:         ReportOnly,
		},
		Lifecycle: Lifecycle{Retracted: Review, Deprecated: ReportOnly},
		Export:    Export{RedactLocalPaths: true},
	}
}

func Strict() Config {
	return Default().WithStrictIntegrity()
}

func (c Config) WithStrictIntegrity() Config {
	c.Name = "strict-integrity-v1"
	c.Verification.RequireAuthenticatedPublicSumDB = true
	c.Verification.FailOnHashMismatch = true
	c.Verification.RequireCompleteCollection = true
	c.Verification.ManifestMismatch = Fail
	return c
}

func HostOf(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%q is not a URL with a host", raw)
	}
	return u.Host, nil
}

func Load(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return Config{}, err
	}
	return Parse(data)
}

func Parse(data []byte) (Config, error) {
	if len(data) > maxConfigBytes {
		return Config{}, fmt.Errorf("%w: larger than %d bytes", ErrInvalid, maxConfigBytes)
	}
	c := Default()
	c.Version = 0
	c.Name = "unnamed"
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := dec.Decode(new(yaml.Node)); err != io.EOF {
		return Config{}, fmt.Errorf("%w: only one YAML document is allowed", ErrInvalid)
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	for _, check := range []func() error{c.checkVersion, c.checkNetwork, c.checkLimits, c.checkActions, c.checkSources, c.checkExceptions} {
		if err := check(); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	}
	return nil
}

func (c Config) checkVersion() error {
	if c.Version != Version {
		return fmt.Errorf("version must be %d", Version)
	}
	if c.Name == "" {
		return errors.New("name must not be empty")
	}
	if c.Export.Telemetry {
		return errors.New("export.telemetry cannot be enabled; this tool has no telemetry")
	}
	if !c.Export.RedactLocalPaths {
		return errors.New("export.redact_local_paths cannot be disabled; reports never contain local paths")
	}
	return nil
}

func (c Config) checkNetwork() error {
	n := c.Network
	if !n.PublicOnly {
		return errors.New("network.public_only=false is not supported; private modules can be inspected from local files")
	}
	for name, raw := range map[string]string{"proxy_url": n.ProxyURL, "deps_dev_url": n.DepsDevURL} {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "https" && u.Scheme != "http" {
			return fmt.Errorf("network.%s must be a plain https URL without credentials", name)
		}
	}
	for _, list := range [][]string{n.AllowedHosts, n.RedirectHosts, n.LocalHosts} {
		for _, h := range list {
			if err := egress.ValidateHost(h); err != nil {
				return err
			}
		}
	}
	for _, p := range slices.Concat(n.PrivatePatterns, n.NoSumDBPatterns) {
		if err := checkPattern(p); err != nil {
			return err
		}
	}
	if strings.ContainsAny(n.UserAgent, "\r\n") {
		return errors.New("network.user_agent contains a line break")
	}
	return within("network", map[string][3]int64{
		"workers":                      {int64(n.Workers), 1, 64},
		"connections_per_host":         {int64(n.ConnectionsPerHost), 1, 16},
		"requests_per_second_per_host": {int64(n.RequestsPerSecondPerHost), 1, 1000},
		"attempts":                     {int64(n.Attempts), 1, 10},
		"timeout_seconds":              {int64(n.TimeoutSeconds), 1, 600},
		"archive_timeout_seconds":      {int64(n.ArchiveTimeoutSeconds), 1, 3600},
	})
}

func checkPattern(p string) error {
	if strings.ContainsAny(p, ", \t") || p == "" {
		return fmt.Errorf("module pattern %q must be a single glob", p)
	}
	if strings.Contains(p, "://") || strings.HasPrefix(p, "/") {
		return fmt.Errorf("module pattern %q must be a module path prefix, not a URL or file path", p)
	}
	if _, err := path.Match(p, ""); err != nil {
		return fmt.Errorf("module pattern %q cannot be used: %w", p, err)
	}
	return nil
}

func (c Config) checkLimits() error {
	l := c.Limits
	return errors.Join(
		within("limits", map[string][3]int64{
			"max_zip_bytes":          {l.MaxZipBytes, 1, modzip.MaxZipFile},
			"max_uncompressed_bytes": {l.MaxUncompressedBytes, 1, modzip.MaxZipFile},
			"max_zip_entries":        {int64(l.MaxZipEntries), 1, 5_000_000},
			"max_metadata_bytes":     {l.MaxMetadataBytes, 1 << 10, 64 << 20},
			"cache_bytes":            {l.CacheBytes, 1 << 20, 1 << 50},
		}),
		within("license", map[string][3]int64{
			"min_coverage_percent": {int64(c.License.MinCoveragePercent), license.MinCoveragePercent, license.MaxCoveragePercent},
			"max_file_bytes":       {c.License.MaxFileBytes, license.MinFileBytes, license.MaxFileBytes},
			"max_candidates":       {int64(c.License.MaxCandidates), 1, license.MaxCandidateFiles},
		}),
	)
}

func within(section string, values map[string][3]int64) error {
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if v := values[name]; v[0] < v[1] || v[0] > v[2] {
			return fmt.Errorf("%s.%s is %d, allowed range is %d to %d", section, name, v[0], v[1], v[2])
		}
	}
	return nil
}

func (c Config) checkActions() error {
	for name, a := range map[string]Action{
		"verification.manifest_mismatch":  c.Verification.ManifestMismatch,
		"license.unknown":                 c.License.Unknown,
		"license.same_scope_disagreement": c.License.SameScopeDisagreement,
		"license.missing_notice":          c.License.MissingNotice,
		"lifecycle.retracted":             c.Lifecycle.Retracted,
		"lifecycle.deprecated":            c.Lifecycle.Deprecated,
	} {
		if !slices.Contains([]Action{Ignore, ReportOnly, Review, Fail}, a) {
			return fmt.Errorf("%s is %q, want ignore, report, review or fail", name, a)
		}
	}
	if c.License.Detector != DetectorName() {
		return fmt.Errorf("license.detector %q is not available; this build pins %s", c.License.Detector, DetectorName())
	}
	return nil
}

func (c Config) checkSources() error {
	if c.Sources.SumDBProof && !c.Sources.SumDB {
		return errors.New("sources.sumdb_proof needs sources.sumdb")
	}
	t := c.Verification.SumDB
	if t == nil {
		return nil
	}
	u, err := url.Parse(t.URL)
	if err != nil || u.Host == "" || u.User != nil || t.Name == "" || len(t.Keys) == 0 {
		return errors.New("verification.sumdb needs a name, a url and at least one key")
	}
	return nil
}

func (c Config) checkExceptions() error {
	for i, e := range c.Exceptions {
		if err := e.validate(); err != nil {
			return fmt.Errorf("exceptions[%d]: %w", i, err)
		}
	}
	return nil
}

func (e Exception) validate() error {
	if (e.Finding == "") == (e.Match == nil) {
		return errors.New("set exactly one of finding or match")
	}
	if e.Match != nil && (e.Match.Rule == "" || e.Match.Module == "") {
		return errors.New("match needs at least rule and module")
	}
	if e.Reason == "" || e.Owner == "" {
		return errors.New("reason and owner are required")
	}
	created, err := time.Parse(DateLayout, e.Created)
	if err != nil {
		return errors.New("created must be a YYYY-MM-DD date")
	}
	expires, err := time.Parse(DateLayout, e.Expires)
	if err != nil {
		return errors.New("expires must be a YYYY-MM-DD date")
	}
	if !expires.After(created) {
		return errors.New("expires must be later than created")
	}
	return nil
}

func (e Exception) Started(now time.Time) bool {
	created, err := time.Parse(DateLayout, e.Created)
	return err == nil && !now.UTC().Before(created.Add(-14*time.Hour))
}

func (e Exception) Expired(now time.Time) bool {
	expires, err := time.Parse(DateLayout, e.Expires)
	return err != nil || !now.UTC().Before(expires.AddDate(0, 0, 1))
}

func (c Config) Digest() (string, error) {
	for _, list := range []*[]string{&c.Network.AllowedHosts, &c.Network.RedirectHosts, &c.Network.LocalHosts, &c.Network.PrivatePatterns, &c.Network.NoSumDBPatterns} {
		if len(*list) == 0 {
			*list = nil
		}
	}
	if len(c.Exceptions) == 0 {
		c.Exceptions = nil
	}
	return jsonx.DigestOf(c)
}
