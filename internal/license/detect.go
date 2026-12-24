package license

import (
	"bytes"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/licensecheck"

	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/spdx"
)

const (
	DetectorID      = "google/licensecheck"
	DetectorVersion = "v0.3.1"
	HeaderScannerID = "spdx-header-scan"
	HeaderVersion   = "1"
	HeaderMarker    = "SPDX-License-Identifier:"

	MaxFileHeaders   = 32
	MaxModuleHeaders = 500
	maxHeaderText    = 512

	MinCoveragePercent = 1
	MaxCoveragePercent = 100
	MinFileBytes       = 1 << 10
	MaxFileBytes       = 16 << 20
	MaxCandidateFiles  = 10_000
)

type Config struct {
	Detector              string `json:"detector"`
	DetectorVersion       string `json:"detector_version"`
	CandidateRulesVersion string `json:"candidate_rules_version"`
	HeaderScanVersion     string `json:"header_scan_version"`
	SPDXListVersion       string `json:"spdx_list_version"`
	MinCoverageBP         int    `json:"min_coverage_bp"`
	MaxFileBytes          int64  `json:"max_file_bytes"`
	MaxCandidates         int    `json:"max_candidates"`
	SourceHeaders         bool   `json:"source_headers"`
	MaxHeaderFiles        int    `json:"max_header_files"`
	HeaderBytes           int64  `json:"header_bytes"`
}

func DefaultConfig() Config {
	return Config{
		Detector:              DetectorID,
		DetectorVersion:       DetectorVersion,
		CandidateRulesVersion: CandidateRulesVersion,
		HeaderScanVersion:     HeaderVersion,
		SPDXListVersion:       spdx.ListVersion(),
		MinCoverageBP:         7500,
		MaxFileBytes:          1 << 20,
		MaxCandidates:         500,
		SourceHeaders:         true,
		MaxHeaderFiles:        500,
		HeaderBytes:           4096,
	}
}

func (c Config) Digest() (string, error) {
	return jsonx.DigestOf(c)
}

func (c Config) Supported() bool {
	d := DefaultConfig()
	return c.Detector == d.Detector && c.DetectorVersion == d.DetectorVersion &&
		c.CandidateRulesVersion == d.CandidateRulesVersion && c.HeaderScanVersion == d.HeaderScanVersion &&
		c.SPDXListVersion == d.SPDXListVersion
}

func (c Config) CheckLimits() error {
	d := DefaultConfig()
	switch {
	case c.MinCoverageBP < MinCoveragePercent*100 || c.MinCoverageBP > MaxCoveragePercent*100:
		return fmt.Errorf("min_coverage_bp is %d", c.MinCoverageBP)
	case c.MaxFileBytes < MinFileBytes || c.MaxFileBytes > MaxFileBytes:
		return fmt.Errorf("max_file_bytes is %d", c.MaxFileBytes)
	case c.MaxCandidates < 1 || c.MaxCandidates > MaxCandidateFiles:
		return fmt.Errorf("max_candidates is %d", c.MaxCandidates)
	case c.MaxHeaderFiles != d.MaxHeaderFiles || c.HeaderBytes != d.HeaderBytes:
		return fmt.Errorf("max_header_files is %d and header_bytes is %d", c.MaxHeaderFiles, c.HeaderBytes)
	}
	return nil
}

type Determination string

const (
	Detected     Determination = "detected"
	Partial      Determination = "partial"
	Unidentified Determination = "unidentified"
)

type Match struct {
	ID    string
	Start int
	End   int
	URL   bool
}

type Detection struct {
	Determination Determination
	CoverageBP    int
	SPDX          []string
	OtherIDs      []string
	Matches       []Match
}

func Detect(text []byte, cfg Config) Detection {
	cov := licensecheck.Scan(text)
	d := Detection{
		Determination: Unidentified,
		CoverageBP:    int(math.Floor(cov.Percent * 100)),
	}
	d.CoverageBP = min(max(d.CoverageBP, 0), 10000)
	for _, m := range cov.Match {
		d.Matches = append(d.Matches, Match{ID: m.ID, Start: m.Start, End: m.End, URL: m.IsURL})
		if id, _, ok := spdx.Lookup(m.ID); ok {
			d.SPDX = append(d.SPDX, id)
		} else {
			d.OtherIDs = append(d.OtherIDs, m.ID)
		}
	}
	slices.Sort(d.SPDX)
	d.SPDX = slices.Compact(d.SPDX)
	slices.Sort(d.OtherIDs)
	d.OtherIDs = slices.Compact(d.OtherIDs)
	switch {
	case len(d.Matches) == 0:
		d.Determination = Unidentified
	case d.CoverageBP >= cfg.MinCoverageBP && len(d.SPDX) > 0:
		d.Determination = Detected
	default:
		d.Determination = Partial
	}
	return d
}

var headerRE = regexp.MustCompile(`^[ \t]*(?://+|/\*+|\*|#+|;+|--|<!--|%+)?[ \t]*SPDX-License-Identifier:[ \t]*(.*)$`)

type Header struct {
	Raw        string
	Expression string
	Licenses   []string
	Unknown    []string
	Compound   bool
	Valid      bool
}

func (h Header) Key() string {
	return h.Raw + "\x00" + h.Expression
}

func ScanHeaders(text []byte) (out []Header, truncated bool) {
	seen := make(map[string]bool)
	for line := range bytes.SplitSeq(text, []byte("\n")) {
		if !bytes.Contains(line, []byte(HeaderMarker)) {
			continue
		}
		m := headerRE.FindSubmatch(bytes.TrimRight(line, "\r"))
		if m == nil || !utf8.Valid(m[1]) {
			continue
		}
		raw := strings.TrimSpace(string(m[1]))
		for _, suffix := range []string{"*/", "-->"} {
			raw = strings.TrimSpace(strings.TrimSuffix(raw, suffix))
		}
		if raw == "" {
			continue
		}
		h := Header{Raw: truncate(raw, maxHeaderText)}
		if expr, err := spdx.ParseExpression(raw); err == nil {
			h.Expression = expr.Normalized
			h.Licenses = expr.Licenses
			h.Unknown = expr.Unknown
			h.Compound = expr.Compound
			h.Valid = len(expr.Unknown) == 0 || allReferences(expr.Unknown)
		}
		if seen[h.Key()] {
			continue
		}
		if len(out) == MaxFileHeaders {
			return out, true
		}
		seen[h.Key()] = true
		out = append(out, h)
	}
	return out, false
}

func WholeLines(text []byte) []byte {
	return text[:bytes.LastIndexByte(text, '\n')+1]
}

func allReferences(ids []string) bool {
	for _, id := range ids {
		if !strings.HasPrefix(id, "LicenseRef-") && !strings.HasPrefix(id, "DocumentRef-") {
			return false
		}
	}
	return true
}

func truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	s = s[:limit]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
