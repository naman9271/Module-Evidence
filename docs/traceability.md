# Traceability

This page connects the project specification to code and tests. Tests in `internal/repocheck` check that every number is here and that every named test exists.

## Requirements

| ID | Requirement | Where | Cases |
|---|---|---|---|
| FR-01 | Exact path and version | `internal/identity` | T01–T05 |
| FR-02 | Files from the module proxy | `internal/fetch`, `inspector` | T01, T02, T06 |
| FR-03 | Public hosts only, unless configured | `internal/egress`, `config` | T16, T35 |
| FR-04 | Zip rules and limits | `internal/archive` | T17–T20 |
| FR-05 | Go `h1` and SHA-256 of the zip | `internal/archive` | T07, T08 |
| FR-06 | Go `h1` of go.mod | `internal/archive` | T10 |
| FR-07 | Comparison with `go.sum` | `internal/integrity/gosum` | T11, T15 |
| FR-08 | Authenticated checksum log | `internal/integrity/sumdb` | T12–T14 |
| FR-09 | How each file was obtained | `inspector`, `evidence` | T06, T45 |
| FR-10 | Served go.mod against the one in the zip | `internal/analyze` | T10, `manifest-differs.yaml` |
| FR-11 | Search for licence and notice files | `internal/license` | T21, T22, T25, T27 |
| FR-12 | Path and hash of each file | `internal/claims`, `evidence` | T22, T33 |
| FR-13 | Licence detector with fixed version | `internal/license` | T24 |
| FR-14 | Several licences kept apart | `internal/claims` | T22, T23 |
| FR-15 | Integrity and licence results separate | `evidence` | T24, T26 |
| FR-16 | Stable claim IDs | `evidence`, `internal/jsonx` | T28, T29 |
| FR-17 | JSON report with schema | `schema` | T34 |
| FR-18 | Minimal and full bundles | `internal/bundle` | T30, T31 |
| FR-19 | Offline bundle check | `internal/bundle` | T32, T33 |
| FR-20 | Offline replay | `internal/bundle`, `internal/analyze` | T30 |
| FR-21 | Report for people | `internal/report` | T38 |
| FR-22 | Cache by content | `internal/store` | T37, T53 |
| FR-23 | Exit codes | `internal/cli` | T14, T32, `TestExitCodes` |
| FR-24 | Clean stop | `cmd/moduleevidence`, `internal/atomicfile` | T36 |
| FR-25 | Module list of a project | `internal/inventory` | T39 |
| FR-26 | Replacements, workspaces, vendor | `internal/inventory` | T40–T42 |
| FR-27 | deps.dev | `internal/acquire/depsdev` | T45 |
| FR-28 | Comparison by scope | `internal/claims` | T43, T44 |
| FR-29 | Retraction and deprecation | `internal/lifecycle` | T46 |
| FR-30 | Difference between bundles | `internal/diff` | T47 |
| FR-31 | Policy, baseline, exceptions | `internal/policy` | T48 |
| FR-32 | SBOM | `internal/export` | T49, T50 |
| FR-33 | Batches that can be resumed | `inspector`, `internal/cli` | T51 |
| FR-34 | Public dataset | `internal/dataset`, `dataset` | T52 |
| FR-35 | CI workflow | `examples/dependency-review` | T54 |
| FR-36 | Library | `inspector`, `examples/library-consumer` | T55 |
| FR-37 | Offline proof of the checksum log (experimental) | `internal/integrity/sumdb` | T56 |
| FR-38 | Go binaries | Not built, see [roadmap](roadmap.md) |  |
| FR-39 | Git and Software Heritage | Not built, see [roadmap](roadmap.md) |  |
| FR-40 | Other ecosystems, HTTP API | Not built, see [roadmap](roadmap.md) |  |

## Deliverables

| ID | Deliverable | Where | Still open |
|---|---|---|---|
| D01 | Gap report | [gap report](research/gap-report.md) | No upstream contact yet |
| D02 | Governance and licence | [LICENSE](../LICENSE), [GOVERNANCE.md](../GOVERNANCE.md), [MAINTAINERS.md](../MAINTAINERS.md), [CONTRIBUTING.md](../CONTRIBUTING.md) |  |
| D03 | Command line tool | [commands](cli.md) | No release yet |
| D04 | Identity engine | `internal/identity` |  |
| D05 | Proxy and local files | `inspector`, `internal/fetch` |  |
| D06 | Safe zip reader | `internal/archive` |  |
| D07 | Go hashes | `internal/archive`, compared with the Go toolchain in `TestT07T10GoToolchainAgrees` |  |
| D08 | Checksum log | `internal/integrity/sumdb`, [trust model](trust-model.md) |  |
| D09 | Local pins | `internal/integrity/gosum` |  |
| D10 | Licence evidence | `internal/license`, [guide](licence-evidence.md) |  |
| D11 | Schema | [schema/v0.1](../schema/v0.1), [examples](../schema/examples), [format](evidence-format/README.md) |  |
| D12 | Claim IDs | `evidence`, `internal/jsonx` |  |
| D13 | Cache | `internal/store`, [operations](operations.md#cache) |  |
| D14 | Bundles | `internal/bundle` |  |
| D15 | Offline check and replay | `internal/bundle`, [example](../examples/offline-audit) |  |
| D16 | Reports | `internal/report`, [exit codes](cli.md#exit-codes) |  |
| D17 | Fixtures | [testdata](../testdata/README.md), 53 cases |  |
| D18 | Security and privacy | [SECURITY.md](../SECURITY.md), [threat model](threat-model.md), [privacy](privacy.md) | No outside review yet |
| D19 | Project inventory | `internal/inventory`, [integrations](integrations.md#go-projects) |  |
| D20 | External metadata | `internal/acquire/depsdev` |  |
| D21 | Comparison and diff | `internal/claims`, `internal/diff` |  |
| D22 | Policy | `internal/policy`, [configuration](configuration.md#policy-rules) |  |
| D23 | SBOM | `internal/export`, [mapping](integrations.md#cyclonedx-mapping) |  |
| D24 | Dataset | [dataset](../dataset/README.md) | Rights and labels not reviewed by a person |
| D25 | Batches and cache care | `inspector`, `internal/store` |  |
| D26 | CI example | [dependency review](../examples/dependency-review/README.md) | Not used in a real repository yet |
| D27 | Library and sample | [library](library.md), [sample](../examples/library-consumer/README.md) | No upstream contact yet |
| D28 | Evaluation | [evaluation](research/evaluation-v0.1.0.md) | No pilot yet |
| D29 | Documentation | This directory |  |
| D30 | Release candidate | [release list](release.md) | Not released |

## Acceptance cases

Names ending in `.yaml` are fixtures in [testdata/modules](../testdata/modules). `TestFixtureCatalogue` runs them all.

| ID | Case | Tests and fixtures |
|---|---|---|
| T01 | Exact version | `TestT01T03T04T05Parse`, `major-suffix.yaml`, `root-mit.yaml` |
| T02 | Uppercase path | `TestT02EscapedKeepsCase`, `uppercase-path.yaml` |
| T03 | Wrong major suffix | `TestT01T03T04T05Parse`, `major-suffix-missing.yaml`, `major-suffix-wrong.yaml`, `major-suffix.yaml` |
| T04 | Pseudo-version and pre-release | `TestT01T03T04T05Parse`, `build-metadata.yaml`, `incompatible.yaml`, `pre-release.yaml`, `pseudo-version.yaml`, `short-version.yaml` |
| T05 | Floating version or traversal | `TestT01T03T04T05Parse`, `floating-branch.yaml`, `floating-latest.yaml`, `path-traversal-identity.yaml` |
| T06 | Metadata names another version | `info-mismatch.yaml` |
| T07 | Valid module zip | `TestT07T10GoToolchainAgrees`, `root-mit.yaml`, `zip-foreign-prefix.yaml` |
| T08 | Same content packed differently | `TestT08SameContentDifferentEncoding` |
| T09 | Changed content | `TestT09T18GoToolchainAlsoRefuses`, `TestT09ChangedContent`, `gosum-conflict.yaml`, `log-mismatch.yaml` |
| T10 | Hash of go.mod | `TestT07T10GoToolchainAgrees`, `TestT10ModHashMatchesPublishedValue`, `manifest-differs.yaml` |
| T11 | Pins for zip and go.mod | `TestT11Parse`, `gosum-match.yaml`, `gosum-mod-only.yaml` |
| T12 | Record in the checksum log | `TestT12Lookup`, `log-mismatch.yaml`, `root-mit.yaml` |
| T13 | Wrong log key or bad answer | `TestT13WrongKey`, `TestT13MalformedLookup` |
| T14 | Checksum log not reachable | `TestT14StrictWithoutLog`, `TestT14Unavailable`, `log-absent.yaml` |
| T15 | Pin and log disagree | `TestT15PinConflict`, `gosum-conflict.yaml` |
| T16 | Private module | `TestT16GoPrivacyVariables`, `TestT16PrivacySettingsAreNeverDroppedSilently`, `TestT16PrivateModules`, `TestT16PrivatePatterns` |
| T17 | Path traversal in a zip | `zip-absolute-path.yaml`, `zip-backslash-path.yaml`, `zip-symlink.yaml`, `zip-traversal.yaml` |
| T18 | Duplicate or colliding names | `TestT09T18GoToolchainAlsoRefuses`, `zip-case-collision.yaml`, `zip-duplicate.yaml` |
| T19 | Too large, packed or unpacked | `TestT19Limits`, `TestT19UnderstatedSizeInHeader`, `TestT19SizeLimit`, `zip-expansion.yaml`, `zip-many-entries.yaml`, `zip-too-large.yaml` |
| T20 | Broken zip | `FuzzT20Read`, `zip-corrupt-entry.yaml`, `zip-garbage.yaml`, `zip-truncated.yaml` |
| T21 | Nested module with root licence | `nested-license-only.yaml`, `nested-module-root-license.yaml` |
| T22 | Several licence files | `two-licenses.yaml` |
| T23 | SPDX expression with OR | `TestT23ScanHeaders`, `TestT23ParseExpression`, `spdx-invalid-expression.yaml`, `spdx-license-ref.yaml`, `spdx-or-expression.yaml` |
| T24 | Unknown licence | `TestT24Canceled`, `TestT24Detect`, `custom-license.yaml`, `empty-license.yaml`, `license-with-additions.yaml`, `spdx-license-ref.yaml` |
| T25 | Notice without licence | `license-and-notice.yaml`, `notice-only.yaml` |
| T26 | No licence file | `no-license.yaml` |
| T27 | Too many candidates | `oversized-license.yaml`, `too-many-candidates.yaml` |
| T28 | Same input, same claims | `TestT28ClaimIDIgnoresOrder`, `TestT28T29RepeatedAnalysis` |
| T29 | Other time, same claims | `TestT28T29RepeatedAnalysis` |
| T30 | Full bundle offline | `TestT30T32CommittedBundles`, `TestT30FullReplayOffline`, `TestT30T32Verify` |
| T31 | Minimal bundle | `TestT31MinimalBundle`, `TestT31VerifyMinimal` |
| T32 | Changed bundle or wrong pin | `TestT30T32CommittedBundles`, `TestT32Tampering`, `TestT32ConsistentlyRewrittenClaims`, `TestT32ReplayChecksTheWholeReport`, `TestT30T32Verify` |
| T33 | Bad manifest | `TestT33MalformedBundles`, `TestT33ParseRejectsAmbiguousDocuments` |
| T34 | Unknown schema version | `TestT34SchemaVersions`, `TestT34InvalidExamples`, `TestT34ReportFromTheFuture` |
| T35 | Bad redirect | `TestT35MaliciousRedirect`, `TestT35Redirects` |
| T36 | Interrupted download | `TestT36SignalsStopTheProgram`, `TestT36AbortLeavesNothing`, `TestT36Interrupted` |
| T37 | Same download in parallel | `TestT37ParallelIdenticalRequests`, `TestT37ConcurrentWriters`, `TestT37ConcurrentFirstUse` |
| T38 | Escape sequences | `TestT38Safe`, `FuzzT38Safe`, `TestT38ReportWithControlCharacters`, `control-characters.yaml` |
| T39 | Unused versions in go.sum | `TestT39UnusedGoSumLines` |
| T40 | Remote replacement | `TestT40RemoteReplacement` |
| T41 | Local replacement, vendor | `TestT41UncollectableModules`, `TestT41LocalReplacementAndVendor` |
| T42 | Workspace | `TestT42Workspace` |
| T43 | Statement about HEAD | `head-assertion.yaml` |
| T44 | Real disagreement | `TestT44BothSidesAreKept`, `source-agreement.yaml`, `source-disagreement.yaml` |
| T45 | Rate limit of an API | `TestT45RateLimitedService`, `TestT45RetriesThenSucceeds` |
| T46 | Later retraction | `TestT46Claims`, `later-deprecation.yaml`, `later-retraction.yaml` |
| T47 | Changed module in a diff | `TestT47T48DiffAndPolicy`, `TestT47ChangedVersion` |
| T48 | Expired exception | `TestT48ExpiryDate`, `TestT47T48DiffAndPolicy`, `TestT48ExpiredException` |
| T49 | Matching SBOM component | `TestT49T50Enrich`, `TestT49MatchingComponent` |
| T50 | Other SBOM parts, signed SBOM | `TestT49T50Enrich`, `TestT50UnrelatedPartsArePreserved`, `TestT50SignedInput` |
| T51 | Batch with failures | `TestT51PartialBatchCanBeResumed` |
| T52 | Dataset without texts | `TestT52Dataset`, `TestT52OnlyMetadataIsPublished`, `TestT52RightsAreChecked` |
| T53 | Cache cleaning with a pinned bundle | `TestT53Cache`, `TestT53GarbageCollection`, `TestT53GarbageCollectionWaitsForReaders`, `TestT53GarbageCollectionIgnoresForeignFiles`, `TestT53GarbageCollectionStaysInsideTheCache` |
| T54 | CI for untrusted changes | `TestT54WorkflowsAreSafeForUntrustedChanges` |
| T55 | Library without the command | `TestT55LibraryExampleNeedsNoCommand` |
| T56 | Offline log proof with a wrong key | `TestT56ProofInBundle`, `TestT56ProofNeedsTheRightKey` |
