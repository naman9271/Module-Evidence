# ADR-005: Own evidence format

Status: Draft, awaiting maintainer sign-off

## Question

Can CycloneDX or SPDX carry the evidence, or do we need our own format?

## Decision

A small JSON format of our own, with published JSON Schemas, plus a mapping to CycloneDX 1.6.

## Reasons

CycloneDX has `evidence.licenses` for detected licences. It has no place for the file a licence was found in with its digest, for the scope of a statement, for two sources that disagree, or for a check that couldn't be done. SPDX 2.3 has file entries but asks for conclusions that this tool doesn't make.

## Consequences

A new format has a cost for everyone who wants to read it. To keep that small, the common fields go into the SBOM and the rest into a sidecar that the SBOM links to. If one of the standards gains these fields, the format should shrink.

in-toto attestations could wrap a report as a predicate. That fits well and isn't built.
