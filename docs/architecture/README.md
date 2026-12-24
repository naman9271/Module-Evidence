# Architecture

```mermaid
flowchart TD
  CLI[internal/cli] --> INS[inspector]
  LIB[your Go program] --> INS
  INS --> EGR[egress policy and HTTP client]
  EGR --> NET[(module mirror, checksum log, deps.dev)]
  INS --> STORE[(cache)]
  INS --> ANA[analyze: files in, claims out]
  VER[bundle verification] --> ANA
  ANA --> ARC[archive: rules, limits, hashes]
  ANA --> LIC[licence files and headers]
  ANA --> CMP[claims and comparisons]
  INS --> REP[report]
  REP --> BUN[bundle]
  BUN --> VER
  REP --> USE[diff, policy, SBOM, dataset]
```

## One inspection

1. Path and version are checked. A floating version, a path that isn't valid, or a wrong major version suffix stops here, before any request.
2. Private modules are sorted out. They get no request at all, and the report says `private`.
3. The files are fetched into the cache: `.info`, `.mod`, `.zip`, and more if deps.dev or lifecycle data was asked for. Each fetch is recorded with URL, time, status, size and digest.
4. `analyze.Run` reads the files. It checks the zip rules and limits, computes hashes, finds licence files, runs the detector and turns everything into claims with IDs.
5. The hashes are compared with `go.sum` and with the checksum log. These are separate checks with separate results.
6. The report is put together, validated against the same rules a reader uses, and stored.

If the zip breaks the rules or a hash doesn't match, the content findings are dropped. The hashes stay in the report as proof of what went wrong.

## One replay

`verify --replay` checks the digest of each file, then calls the same `analyze.Run` with the files from the bundle and the detector settings from the report. The claim IDs have to be equal. Nothing in this path creates an HTTP client. CI also runs it in a network namespace without interfaces.

Answers of the checksum log, `go.sum` and deps.dev aren't asked again. The recorded ones are used and stay marked as recorded.

## Boundaries

- The analysis returns observations. It has no idea of a good or bad licence.
- The comparison only sees claims. It doesn't know where they came from beyond their `source` field.
- Policy reads finished reports and writes a separate document. It never edits a report.
- Exporters never change a claim to make it fit. What doesn't fit goes to the sidecar.

## Decisions

These are drafts that describe what the code does and why. The maintainer still has to read, change or accept them.

| | |
|---|---|
| [ADR-001](adr/001-standalone-project.md) | Standalone project or upstream contribution |
| [ADR-002](adr/002-exact-versions.md) | Exact versions only |
| [ADR-003](adr/003-checksum-log.md) | Checksum log client |
| [ADR-004](adr/004-licence-detector.md) | Licence detector |
| [ADR-005](adr/005-evidence-format.md) | Own evidence format |
| [ADR-006](adr/006-canonical-json.md) | Canonical JSON and claim IDs |
| [ADR-007](adr/007-cache-and-bundles.md) | Cache and bundle layout |
| [ADR-008](adr/008-dataset-rights.md) | What the dataset may contain |
| [ADR-009](adr/009-project-inventory.md) | Where the module list comes from |
| [ADR-010](adr/010-compatibility-and-releases.md) | Compatibility and releases |
