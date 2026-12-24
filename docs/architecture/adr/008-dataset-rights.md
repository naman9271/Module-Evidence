# ADR-008: What the dataset may contain

Status: Draft, awaiting maintainer sign-off

## Question

Which parts of the collected evidence can be published?

## Decision

Facts only: hashes, sizes, file names, licence identifiers, repository addresses, dates and comparison results. No module source, licence or notice texts, retraction messages or raw API answers. The export code uses a fixed list of fields and leaves out free text. A claim that loses a field is marked with `redacted_fields`.

The compilation is offered under CC-BY-4.0, because deps.dev data comes under CC-BY 4.0 and needs attribution.

The capture bundle that a dataset is built from does contain third-party text. It isn't published. Its digest is in the manifest.

## Alternatives

CC0 is easier to reuse but doesn't fit data that needs attribution. Publishing the module zips would allow a full replay by anyone, but each one has its own licence, and some of them restrict redistribution. The module mirror already offers them.

## Open

This is an engineering view, not legal advice. Someone with the right knowledge should still review it. See [corpus/RIGHTS.md](../../../corpus/RIGHTS.md).
