# ADR-006: Canonical JSON and claim IDs

Status: Draft, awaiting maintainer sign-off

## Question

How does the same claim get the same ID on every machine?

## Decision

The ID is the SHA-256 of a fixed selection of fields (`claim-v1`), written as JSON in the form of RFC 8785. Numbers are restricted to integers that every JSON library reads exactly, so the hard part of RFC 8785, printing floating point numbers, never comes up. Lists that have no order are sorted first.

Time, run ID, tool version and URLs are not part of the ID. The detector version and settings are, because another detector makes another claim.

The parser refuses duplicate keys, unknown fields and invalid UTF-8, so that a document can't mean two things.

## Alternatives

Hashing the bytes of the report would change the ID with every timestamp. A binary format such as CBOR has cleaner rules but can't be read in an editor.

## Consequence

A change to the selection of fields needs a new name (`claim-v2`) and a new schema version. Golden values in the tests catch accidental changes.
