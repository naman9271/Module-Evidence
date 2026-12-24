package bundle

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/naman9271/Module-Evidence/evidence"
)

const (
	manifestName = "manifest.json"
	readmeName   = "README.txt"
	versionName  = "schema-version.txt"
	reportsDir   = "reports/"
	blobsDir     = "blobs/sha256/"

	maxManifestBytes = 64 << 20
	maxReportBytes   = 64 << 20
	maxFiles         = 200_000

	DefaultMaxTotal = 8 << 30
)

var (
	ErrInvalid = errors.New("invalid evidence bundle")
	ErrTamper  = errors.New("evidence bundle failed its integrity check")
	ErrLimit   = errors.New("evidence bundle exceeds a size limit")

	reportName = regexp.MustCompile(`^reports/([0-9a-f]{64})\.json$`)
	blobName   = regexp.MustCompile(`^blobs/sha256/([0-9a-f]{64})$`)
)

const rightsText = "Embedded files keep the licences and copyright of their authors. This bundle grants no rights to them. Check that you may redistribute the embedded files before sharing a bundle that contains them."

func reportPath(digest string) string {
	return reportsDir + strings.TrimPrefix(digest, "sha256:") + ".json"
}

func blobPath(digest string) string {
	return blobsDir + strings.TrimPrefix(digest, "sha256:")
}

func versionDocument() []byte {
	return []byte(evidence.SchemaVersion + "\n")
}

func readmeDocument(m *evidence.BundleManifest) []byte {
	var b strings.Builder
	embedded := 0
	for _, blob := range m.Blobs {
		if blob.Embedded {
			embedded++
		}
	}
	fmt.Fprintf(&b, "Evidence bundle, schema %s, profile %s\n\n", m.SchemaVersion, m.Profile)
	fmt.Fprintf(&b, "Contents\n  %d module reports under reports/\n  %d embedded files under blobs/sha256/\n  %d files referenced by digest only\n\n", len(m.Reports), embedded, len(m.Blobs)-embedded)
	fmt.Fprintf(&b, "What it supports\n  Offered replay level: %s\n", m.ReplayLevel)
	b.WriteString("  L0  the recorded claims can be read\n")
	b.WriteString("  L1  embedded files can be checked against the manifest\n")
	b.WriteString("  L2  hashes and licence findings can be recomputed from the embedded files\n\n")
	b.WriteString("What it does not show\n")
	b.WriteString("  The manifest is not signed. Compare its digest with one you received separately.\n")
	b.WriteString("  A hash match does not identify the publisher and does not show that the code is safe.\n")
	b.WriteString("  Detected licences are findings about files, not legal conclusions.\n")
	b.WriteString("  Retractions and other external facts are as observed on the recorded dates.\n\n")
	b.WriteString("Usage\n  moduleevidence verify <bundle> --offline --replay\n\n")
	fmt.Fprintf(&b, "Rights\n  %s\n", m.Rights)
	return []byte(b.String())
}
