# ADR-001: Standalone project or upstream contribution

Status: Draft, awaiting maintainer sign-off

## Question

Go tools, deps.dev, go-licenses and SBOM generators already name licences and check hashes. Is there a reason for another project?

## What we found

The [gap report](../../research/gap-report.md) runs three of them on the same modules. They are good at listing licences. None of them gives a file that links each statement to the digest of the bytes behind it and lets another person repeat the analysis offline.

## Decision

Build a small standalone tool and library around that one missing piece. Use existing code for everything else: `golang.org/x/mod` for Go semantics and the checksum log, `licensecheck` for matching, CycloneDX for SBOMs. Don't build a new detector, SBOM generator or metadata service.

## Alternatives

- **Extend go-licenses or cyclonedx-gomod.** Still possible, and better for users of these tools. The evidence format and the replay would have to come first, because neither has a place for them. `enrich` is a step in this direction.
- **Publish only a corpus.** Useful, and part of this project, but a corpus without a tool can't be checked.

## Open

No upstream team has been asked yet, and nobody outside the project has said that they need this. If interviews show no need, the right result is to offer the parts upstream and stop. See the [interview guide](../../research/interview-guide.md).
