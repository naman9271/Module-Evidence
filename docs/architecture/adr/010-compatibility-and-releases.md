# ADR-010: Compatibility and releases

Status: Draft, awaiting maintainer sign-off

## Question

What do we promise about formats, Go versions and release files?

## Decision

- Schemas have their own version, `0.1.0` now, separate from the tool. A reader refuses other major versions and newer minor versions instead of guessing.
- The two latest Go releases are supported, as the Go project does. CI runs both on Linux, macOS and Windows.
- A release has binaries, schemas, an SBOM, the licences of the dependencies, `SHA256SUMS` and a GitHub build provenance attestation. A person publishes the draft.
- Binaries are built with `-trimpath` and without a build ID. Two builds from separate clean clones gave the same bytes for all release files. That was tested on one machine only, so we don't promise it.

## Alternatives

GoReleaser does the same with more features. A short script is easier to check and has no dependencies of its own.

## Open

How long an old schema version stays readable after 1.0 has to be decided before 1.0.
