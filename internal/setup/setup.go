package setup

import (
	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/internal/archive"
	"github.com/naman9271/Module-Evidence/internal/egress"
	"github.com/naman9271/Module-Evidence/internal/integrity/sumdb"
	"github.com/naman9271/Module-Evidence/internal/license"
)

func Detector(c config.Config) license.Config {
	d := license.DefaultConfig()
	d.MinCoverageBP = c.License.MinCoveragePercent * 100
	d.MaxFileBytes = c.License.MaxFileBytes
	d.MaxCandidates = c.License.MaxCandidates
	d.SourceHeaders = c.License.SourceHeaders
	return d
}

func Egress(c config.Config, offline bool) *egress.Policy {
	return &egress.Policy{
		Offline:         offline,
		AllowedHosts:    c.Network.AllowedHosts,
		RedirectHosts:   c.Network.RedirectHosts,
		LocalHosts:      c.Network.LocalHosts,
		PrivatePatterns: c.Network.PrivatePatterns,
		NoSumDBPatterns: c.Network.NoSumDBPatterns,
	}
}

func SumDBRoot(c config.Config) sumdb.TrustRoot {
	if t := c.Verification.SumDB; t != nil {
		return sumdb.TrustRoot{Name: t.Name, URL: t.URL, Keys: t.Keys}
	}
	return sumdb.PublicTrustRoot()
}

func ArchiveLimits(c config.Config) archive.Limits {
	return archive.Limits{
		MaxCompressed:   c.Limits.MaxZipBytes,
		MaxUncompressed: c.Limits.MaxUncompressedBytes,
		MaxEntries:      c.Limits.MaxZipEntries,
	}
}
