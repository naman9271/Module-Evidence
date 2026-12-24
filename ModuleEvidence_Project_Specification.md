# ModuleEvidence
## Product requirements, technical architecture, implementation roadmap and acceptance specification

**Status:** Research and design draft — not implemented, not a grant application  
**Working name:** ModuleEvidence (name, namespace and trademark clearance pending)  
**Prepared:** 24 December 2026  
**Primary language:** Go  
**Proposed software licence:** Apache-2.0, subject to dependency and upstream compatibility review  
**Primary audience:** Go maintainers, release engineers, SBOM producers, open-source metadata infrastructure operators and compliance reviewers  
**Proposed first release:** local-first CLI and Go library; no hosted service required  
**Related funding:** NLnet CodeSupply; possible future FLOSS/fund sustainability support


---

## 0. Reading guide

- §§1–5: why the project should exist, evidence, competition, product boundaries, users and requirements.
- §§6–13: architecture, Go-specific semantics, data model, evidence acquisition, integrity verification, licence analysis, claims and reconciliation, CLI.
- §§14–19: standards integration, security, storage and reproducibility, public data, testing and operational performance.
- §§20–23: repository, backlog, milestones, deliverables and releases.
- §§24–27: funding, adoption, risk, first steps and references.

The keywords MUST, SHOULD and MAY describe proposed engineering requirements, not existing capabilities. P0 denotes a first useful release, P1 the pilot/stable release, and P2 optional later research. All numerical targets are provisional engineering acceptance targets; calibrate on measured pilot workloads.

## 1. Executive summary and product vision

ModuleEvidence is a local-first, open-source toolkit for collecting, linking and independently inspecting evidence about a **specific version of a Go module**. It addresses a narrow but important distinction in software supply-chain tooling: a metadata service can tell a developer a module's licence or origin, while an auditor may need to know the exact files, version, acquisition method, verification policy and detector that support that assertion.

The software will take an explicit module path and canonical version, or the selected dependencies of a Go project, retrieve the corresponding module artefacts, calculate Go-compatible content hashes, check available trusted checksum records, locate licence and notice evidence, compare assertions from supported sources, and produce a portable report that can be re-examined offline. It will expose limitations and missing data rather than invent certainty. The first version should not crawl the entire Go ecosystem or build a universal software compliance platform.

**Positioning:** An evidence and reproducibility layer for existing SBOM and metadata tools, not a replacement for them.

**One-line value proposition:** Know exactly which Go module version a metadata claim describes, where the claim came from, and what evidence can independently support it.

### 1.1 Desired outcomes

1. A developer can examine `module@version` and see whether acquired bytes match expected Go hashes, without confusing that fact with publisher identity.
2. A compliance engineer can distinguish a licence file included in a module ZIP from a licence seen in a repository's current default branch.
3. A data curator can review two conflicting source assertions without one being silently overwritten.
4. A reviewer can replay deterministic analyses from a portable bundle with no network access, knowing which original trust decisions cannot be replayed.
5. An SBOM producer can attach version-scoped findings to existing components without creating unsupported licensing conclusions.
6. Upstream metadata projects can reuse the library, fixtures, data format or connectors rather than depend on a new proprietary service.

### 1.2 Product principles

- Exact version identity first; mutable facts must carry observation time.
- Evidence before conclusions; unknown is a valid outcome.
- Separate integrity, authenticity, provenance, licensing, policy and vulnerability signals.
- Reuse established Go primitives and open standards.
- Offline usability, no required central account and opt-in network sharing.
- No execution of downloaded project code; no silent modification of the user's repository or module cache.
- Human-readable reports and machine-readable records with the same meaning.
- Measurable reproducibility and independent verification rather than opaque trust scores.
- Contribute upstream when an existing project can solve the same problem better.

## 2. Real problem and supporting research

### 2.1 What is already established

The official Go module system defines canonical versions, a module proxy protocol, content hashing, a checksum database, module ZIP inclusion/exclusion rules, nested modules and replacement directives [R1–R6]. This is a strong existing security foundation. It should not be recreated as a custom registry or cryptographic protocol.

Licence information can depend on the exact distribution and scope of files. Go's published ZIP construction rules can copy the repository-root `LICENSE` into a nested module's archive if the module root lacks that specific file. A repository's current licence and a historical module archive need not agree. Go package discovery and deps.dev already perform licence detection [R7–R9]. Detection results are not necessarily a legally definitive licence conclusion.

The documented examples below provide useful starting points for validation, not proof of unmet demand for this particular product.

| Evidence | Documented fact | Investigation required |
|---|---|---|
| [Go modules reference][R1] | Downloaded module ZIPs and `.mod` files have Go-defined hashes; `go.sum` may retain unused versions; replacements can alter selected code. | Test exact-version identity, selected graph and hash policy with fixtures. |
| [go-licenses issue #186][R10] | Reported difficulty locating the repository-root licence for a nested module. | Reproduce with a supported current release; check whether resolved upstream. |
| [pkg.go.dev licence policy][R7] | Licence detection is affected by file naming and text variations. | Construct cases with multiple files, notices and nonstandard names. |
| [deps.dev API and FAQ][R8] [R9] | Version-level licence metadata and multiple metadata sources already exist; dependency graphs may differ with analysis assumptions. | Determine whether field-level artefact evidence can be exported and replayed today. |
| [cyclonedx-gomod][R11] | Existing Go SBOM generation already distinguishes some detected licences as evidence. | Compare native evidence export and avoid duplicating functionality. |
| [lichen][R12] | Existing binary-based licence analysis retrieves dependency modules. | Compare exact-version collection and offline evidence portability. |
| [golicense][R13] | Its documented historical limitation involved default-branch licence lookup. | Historical example only; do not assume modern scanners share this limitation. |
| [CodeSupply][R14] | The call seeks better open software metadata, accessible datasets and reusable infrastructure. | Ask existing funded projects what provenance/evidence integration they lack. |

### 2.2 Typical workflow failure

A team updates a dependency from `v1.3.0` to `v1.4.0`. Their automated report contains a licence identifier from a metadata API, while a reviewer finds a different licence on the repository web page. The build's `go.sum` can confirm content hashes, but it does not explain licence scope, historical changes or the origin of the external assertion. The reviewer must collect files and manually record findings. A useful tool would show the exact distribution, preserve the two assertions with their scopes, and let another reviewer reproduce the relevant evidence.

This example is fictional. The discrepancy is not necessarily an error: the repository page may describe a newer revision or a different part of the repository.

### 2.3 Validation hypotheses

- H1: Exact-version artefact evidence helps reviewers resolve real licence metadata discrepancies faster than current workflows.
- H2: Current tools provide useful facts but at least one intended user lacks a portable, inspectable bundle linking claims to exact file hashes and detector configurations.
- H3: A Go-only library and small fixture set are useful to existing dataset maintainers; a new central aggregator is unnecessary.
- H4: Teams will run evidence diffs on dependency update PRs if latency and false alarms are acceptable.
- H5: Offline replay is valuable to air-gapped or reproducibility-sensitive organisations.

Falsify these hypotheses early. If an existing tool satisfies H1–H5 sufficiently, propose an upstream contribution or stop the standalone implementation.

## 3. Competition, differentiation and upstream strategy

| Existing project | Established capabilities | ModuleEvidence must not duplicate | Candidate complementary contribution |
|---|---|---|---|
| Go toolchain, `x/mod`, module mirror and checksum database | Version resolution, download, integrity mechanisms, ZIP and hash primitives | Alternate module resolver or checksum network | Reuse official primitives and expose an audit trail with explicit trust policy. |
| deps.dev | Versioned package metadata, dependency graphs, licences and security data | New general metadata search API | Preserve retrieved version-scoped claims and evidence conflicts; validate missing capabilities with maintainers. |
| Ecosyste.ms | Open package ecosystem datasets and APIs | Ecosystem-wide package aggregator | Reusable Go evidence record export or contribution to existing dataset pipeline. |
| AboutCode / ScanCode | Software composition and sophisticated licence detection | New licence classifier or compliance suite | Version-specific input and provenance, integration using existing scan results. |
| google/go-licenses | Go dependency licence analysis and collection | Another simple licence list command | Capture file evidence, source attribution, historical scope and replay. |
| lichen | Go binary licence analysis | Binary-only licence scanner | Optional metadata input adapter and portable evidence. |
| CycloneDX/cyclonedx-gomod | Go SBOMs including licence evidence | General Go SBOM generator | Enrich existing SBOMs with portable supporting evidence. |
| Syft | Multi-ecosystem SBOM generation | Package discovery at scale | Optional SBOM input; preserve evidence sidecar. |
| govulncheck / OSV | Vulnerability information and analysis | New CVE database or reachability scanner | Optional version-scoped advisory claims; delegate application analysis. |
| Software Heritage | Archive and persistent source identifiers | Independent source archive | Link observed archival identifiers when verified; do not assume archive coverage. |

### 3.1 Differentiation gate

Before investing in a standalone project, compare at least three tools (recommended: go-licenses, cyclonedx-gomod and deps.dev) on a shared corpus. Record version, flags, exact input, resulting output, network requirements and whether another reviewer can reproduce a claim without network access. Measure effort required to investigate three discrepancies. Publish an honest comparison; support for an existing feature in another tool must be acknowledged.

Contact at least two upstream teams with reproducible examples and ask whether they would prefer an adapter, an extension to their evidence format, a benchmark corpus or a library. Do not claim affiliation or planned integration without their agreement. Choose a standalone repository only if a clearly defined missing capability and maintainership plan remain.

## 4. Audience and use cases

| Persona | Typical task | Desired output | Frequency |
|---|---|---|---|
| Go application engineer | Review a dependency upgrade | Old/new evidence diff and unresolved warnings | Each dependency update |
| Go module maintainer | Check licence and origin evidence of a published release | Release evidence bundle | Each release |
| SBOM producer | Enrich an existing Go component inventory | Standards-compatible export plus sidecar | Each build/release |
| Compliance reviewer | Investigate licensing discrepancy | Source-attributed file evidence, no forced conclusion | Audit or review |
| Open metadata curator | Improve quality of existing reference data | Version-specific assertions and conflict records | Batch processing |
| Offline/air-gapped operator | Validate an acquired bundle | Local verification and clear trust limitations | Imports or audits |

### 4.1 User journeys

**Journey A — inspect one module:** select exact path/version; see fetch policy and artefact integrity; identify licence and notice file evidence; compare optional external source assertions; export bundle and share with a reviewer.

**Journey B — dependency PR:** compare two previously generated bundles or selected module inventories. Detect newly introduced versions, changes in detected evidence, missing files, new unresolved assertions and changed policies. A baseline-aware policy avoids failing every build for historical unknowns.

**Journey C — curator:** load a bounded public manifest of versioned modules; collect evidence with rate limits; export deterministic metadata snapshots and data dictionary; submit a correction to an upstream project where appropriate.

**Journey D — offline audit:** import a bundle on a disconnected host; verify bundle digests and local analysis; report whether expected Go hashes can be independently corroborated by local trust roots or only by captured observations.

## 5. Objectives, scope and functional requirements

### 5.1 Scope by release

| P0: first release | P1: stable/pilot | P2: only after demand |
|---|---|---|
| Exact public module versions; proxy ZIP and mod; Go-compatible hash verification; bounded licence file discovery; deterministic detector; evidence schema and bundle; offline replay; CLI; fixtures | Trusted project dependency inventory; external deps.dev comparison; version diff and policy; SBOM sidecar/one exporter; retraction observations; dataset; CI; upstream integration attempt | Independent offline checksum-log proof packaging; additional ecosystems; private repositories; binary input; extra source adapters; optional local API |

### 5.2 Non-goals

- No malware verdict, trust score, automated legal advice or assertion of licence compliance.
- No guarantee that a checksum proves authorship, an uncompromised publisher, benign content or equivalence to a Git commit.
- No automatic CVE discovery, fix generation or licence remediation.
- No crawling all modules, general-purpose SBOM replacement, blockchain, AI inference or proprietary cloud backend.
- No execution of downloaded code, build steps, `go generate`, tests, Git hooks or arbitrary repository scripts.
- No automatic writes to dependency repositories, issue trackers, user's `go.mod` or `go.sum`.
- No support for arbitrary local replacements as if they were authenticated public modules.
- No unreviewed redistribution of module source archives or copyrighted third-party content in the public dataset.

### 5.3 Requirement catalogue

| ID | Priority | Requirement | Acceptance condition |
|---|---|---|---|
| FR-01 | P0 | Validate module path and canonical version with `x/mod`. | Reject invalid paths, traversal, floating refs and invalid path/major combinations. |
| FR-02 | P0 | Fetch explicit version `.info`, `.mod`, `.zip` via configured Go proxy. | Fixture proxy requests match escaped protocol paths; never request latest. |
| FR-03 | P0 | Enforce public-only defaults and opt-in host configuration. | Private patterns never contact public services. |
| FR-04 | P0 | Verify ZIP format and enforce size/time budgets. | Malformed and oversized archives fail safely. |
| FR-05 | P0 | Compute Go ZIP `h1` and independent raw SHA-256. | Match documented fixture hashes; distinguish encodings. |
| FR-06 | P0 | Compute Go `.mod` `h1` independently. | Match Go tooling for known fixtures. |
| FR-07 | P0 | Compare against optional local `go.sum`. | ZIP and `/go.mod` entries handled separately; mismatch preserved. |
| FR-08 | P0 | Obtain authenticated sumdb evidence using existing libraries. | Matching records, failures, unsupported/private policies and mismatches are distinguishable. |
| FR-09 | P0 | Record artefact acquisition metadata. | Every artefact has source, digest, size and acquisition status. |
| FR-10 | P0 | Compare `.mod` with ZIP-contained `go.mod` when meaningful. | Differences are recorded; synthesized legacy mod handled explicitly. |
| FR-11 | P0 | Enumerate licence/notice candidates. | Recognises root and nested candidates; bounded deterministic traversal. |
| FR-12 | P0 | Record exact file hashes and paths. | Every detected file claim links to matching evidence bytes or digest-only reference. |
| FR-13 | P0 | Integrate deterministic licence detector. | Detector version/config/SPDX list version captured; uncertain results marked. |
| FR-14 | P0 | Preserve multiple candidate licences and scope. | No automatic AND/OR inference without explicit evidence. |
| FR-15 | P0 | Model integrity and licence observations separately. | Schema permits verified bytes and unknown licence simultaneously. |
| FR-16 | P0 | Generate stable claim identifiers. | Same semantic observation produces same ID under declared canonicalisation. |
| FR-17 | P0 | Export portable versioned JSON report. | Validates against published JSON Schema. |
| FR-18 | P0 | Export minimal and full evidence bundles. | Both contain manifest, digests, provenance and capability limitations. |
| FR-19 | P0 | Verify bundle integrity offline. | Tampering/missing required blobs detected, zero network calls. |
| FR-20 | P0 | Replay deterministic evidence analyses offline. | Same blobs/tool/config produce same semantic results; lack of blobs reported. |
| FR-21 | P0 | Human-readable terminal report. | Distinguishes evidence status and actionable unknowns. |
| FR-22 | P0 | Content-addressed local store. | Atomic writes, deduplication, digest validation, no global cache pollution. |
| FR-23 | P0 | Structured failures and exit codes. | CI can distinguish policy failures from operational/integrity failures. |
| FR-24 | P0 | Safe cancellation and cleanup. | Ctrl-C/timeouts leave no completed record for unfinished collection. |
| FR-25 | P1 | Import trusted selected module inventory. | Does not mistake all go.sum entries for actual selected dependencies. |
| FR-26 | P1 | Represent replacements/workspaces/vendor scope. | Requested and effective identity preserved; unsupported local data explicit. |
| FR-27 | P1 | Read deps.dev version metadata. | Captures source response digest and version scope; optional failures do not erase local evidence. |
| FR-28 | P1 | Preserve cross-source claims and discrepancies. | Comparison is scope-aware, stable and explainable. |
| FR-29 | P1 | Record retraction/deprecation assertions. | Observation time and controlling version/source captured; no blanket not-retracted claim. |
| FR-30 | P1 | Compare old and new bundles. | Added/removed versions and substantive vs observational changes separated. |
| FR-31 | P1 | Local policy evaluation and baseline. | Deterministic rules, named exceptions and expiry; no implied legal conclusions. |
| FR-32 | P1 | SBOM enrichment or evidence sidecar. | Round-trip matches exact component identities; schemas validate. |
| FR-33 | P1 | Batch collection from bounded explicit manifest. | Rate limited, resumable, partial failure manifest. |
| FR-34 | P1 | Public metadata-only reference dataset. | Licensed, versioned, source-attributed and reproducible within stated limits. |
| FR-35 | P1 | CI workflow with reports. | Safe for untrusted PRs; no privileged credentials or uncontrolled egress. |
| FR-36 | P1 | Go library documented for upstream integrators. | Example consumer runs without invoking CLI. |
| FR-37 | P2 | Portable sumdb inclusion/consistency replay. | Independently trusted key, checkpoint/proofs and explicit consistency scope. |
| FR-38 | P2 | Import Go binary build metadata. | Treats embedded metadata as untrusted declaration, not proof of binary-source equivalence. |
| FR-39 | P2 | Git/Software Heritage origin verification. | Requires immutable revision and explicit tree-comparison semantics. |
| FR-40 | P2 | Additional ecosystem adapters/local HTTP API. | Only after consumer demand; preserves local-first security model. |

## 6. Architecture and technology choices

```mermaid
flowchart TD
  A[CLI or Go library] --> B[Input validation and policy]
  B --> C[Exact module identity / imported inventory]
  C --> D[Module proxy or local bundle]
  D --> E[Bounded artifact reader]
  E --> F[Go hash and trust verification]
  E --> G[License evidence collector]
  C --> H[Optional metadata source adapters]
  F --> I[Typed observations and claims]
  G --> I
  H --> I
  I --> J[Scope-aware comparison and policy]
  I --> K[Content-addressed store]
  J --> L[Report / bundle / evidence sidecar]
  K --> L
  L --> M[Offline verification and replay]
```

| Layer | Proposed implementation | Responsibilities |
|---|---|---|
| CLI | Cobra or stdlib flag subcommands | Validate flags, signals, progress, stdout/stderr and exit codes. |
| Identity | `golang.org/x/mod/module`, `semver`, `modfile` | Canonical identities, version and path escaping, directives. |
| HTTP transport | `net/http`, context, explicit host policies | Fetch, bounded redirects, timeout, rate limits and redaction. |
| Archive | `archive/zip`, `golang.org/x/mod/zip` | Inspect ZIP entries without executing or blindly extracting. |
| Hash | `crypto/sha256`, `x/mod/sumdb/dirhash` | Raw content hashes and Go content hashes. |
| Checksum DB | `x/mod/sumdb`, `note`, approved trust roots | Authenticated lookup; checkpoint/cache handling. |
| Detector | Evaluate Go-native existing detectors such as licensecheck | Deterministic licence signals with versioned configuration. |
| Claims | Typed structs, strict validation, versioned JSON schema | Provenance, scope, stable IDs, comparison outcomes. |
| Storage | Local directory content-addressed store; optional SQLite index later | Bounded persistence, transactional manifest publication. |
| Export | Standards-specific adapter and independent sidecar | Prevent loss of claim meaning or unsupported assertions. |
| Tests | `testing`, `httptest`, Go fuzzing, race detector | Controlled fixtures and deterministic behaviour. |
| Distribution | GoReleaser optional, signed checksums and CI | Portable binary and versioned schema releases. |

Pin compatible dependency versions and record the supported Go toolchain at implementation kickoff. No particular current Go version is assumed in this design. The core library should avoid CLI dependencies; consider `internal/` for unstable details and expose a small public package only once the API stabilises. No mandatory database or HTTP server for v0.1.

### 6.1 Responsibility boundaries

The collector returns raw observations, never a compliance result. The verifier reports integrity checks for separate artefacts. The licence analyser reports candidate evidence and explicit limitations. The comparison layer consumes typed claims and knows nothing about HTTP. Policy evaluates findings separately from evidence. The exporter never mutates the underlying claims to make a report look clean. Every network operation receives a context and acquisition policy; offline replay uses a transport that rejects all requests.

### 6.2 Collection sequence

```mermaid
sequenceDiagram
  participant U as User
  participant C as Collector
  participant P as Go proxy
  participant S as Checksum DB client
  participant L as License analyzer
  participant R as Report store
  U->>C: Inspect exact module and version
  C->>C: Validate identity, privacy policy and limits
  C->>P: Request .info, .mod, .zip
  P-->>C: Artifacts or explicit errors
  C->>C: Validate ZIP and compute hashes
  C->>S: Authenticated checksum lookup (when allowed)
  S-->>C: Verified record or failure
  C->>L: Bounded artifact bytes
  L-->>C: File-scoped observations
  C->>R: Commit blobs and versioned manifest
  R-->>U: Report and assurance summary
```

## 7. Go module semantics: correctness requirements

### 7.1 Identity and selected graph

- A module is not identical to a package import path, repository, Git tag or binary. Use the module path and canonical version together as primary identity. Preserve case and validate path/major version with Go tooling. Support valid pseudo-versions, pre-releases and `+incompatible` only where the official rules permit them. No `@latest`, branch names or implicit resolution in exact-module mode.
- Use `module.EscapePath` and `module.EscapeVersion` rather than hand-building proxy paths. Reject invalid identities before network access. Distinguish Package URL (purl) ecosystem representation from raw Go identity; use a conforming library and test round trips.
- `go.sum` is a record of hashes, not a lockfile or complete selected dependency graph. Import the selected build list separately (e.g. a trusted capture of `go list -m -json all`). Decode a stream of JSON objects, not an assumed single array. Store toolchain, workspace status, working directory context (redacted), graph mode and collection time. A selected module list is not a list of linked packages in a specific binary.
- A `replace` directive can map an apparent dependency to another version/module or local path. Preserve declared and effective identity; never verify the original when the actual code comes from a replacement. A local replacement has no public immutable module version unless independently established. Local paths must not appear in shared reports by default.
- A `go.work` may affect selected dependencies and replacements. Vendor mode may contain a subset of module content. A source-based inventory, vendor inventory and compiled binary build information have distinct scopes. Mark unsupported modes as incomplete rather than returning a successful audit.
- The P0 CLI requires explicit versions or locally provided artefacts. P1 inventory mode accepts trusted exported metadata first. Optional active `go list` mode must be opt-in, constrained and independently reviewed for egress, toolchain downloads and file modification risk. Never run the Go command against untrusted source with ambient credentials or an unrestricted network.

### 7.2 Artifact semantics

| Artefact | Meaning | Integrity treatment |
|---|---|---|
| `.zip` | Distribution of files under exact module/version prefix | `dirhash.HashZip` plus raw SHA-256; validate ZIP constraints first. |
| `.mod` | Module manifest served by proxy, potentially synthesized for legacy modules | Go-compatible `.mod` hash over logical name `go.mod`, plus raw SHA-256. |
| `.info` | Version/time metadata from proxy | Raw SHA-256 for captured bytes; not authenticated by module h1. |
| `.zip` embedded `go.mod` | File within distributed archive, if present | Covered by ZIP content hash; not interchangeable with independently acquired `.mod`. |
| `go.sum` | Local expected hashes | Record origin, digest and trust policy; not a signed proof by itself. |
| Checksum log record | Authenticated module hash assertions if verified | Trust configured log key and authenticated lookup, not arbitrary HTTP text. |
| Licence file | Text at a particular archive path | File digest + scope + detector output; no automatic legal conclusion. |

Go's module ZIP content hash is based on ordered file names and contents, not ZIP compression or archive timestamps. Two differently encoded ZIPs can have the same `h1` but different raw SHA-256. Conversely, hashing ZIP bytes with SHA-256 is not the Go checksum algorithm. Compute the `.mod` hash using `dirhash.Hash1` with the single logical filename `go.mod` (verify against toolchain fixtures). Use `zip.CheckZip` and enforce independent actual-read limits: header validation alone is insufficient for decompression safety. Do not assume all distributions have an embedded `go.mod`.

### 7.3 Nested modules and licences

Go module archives generally exclude nested modules and vendor contents according to the module ZIP rules. For a nested module, repository-root `LICENSE` may be copied into the archive under Go's construction rules; archive contents alone do not prove whether that file was copied or originated locally. Record `origin=module_archive` as observed, `repository_root_inheritance=unknown` unless corroborated by a version-specific source tree. Do not use a current repository licence to fill missing historical evidence automatically. A notice file can be important even if it does not contain a recognised licence identifier.

## 8. Acquisition and network policy

### 8.1 Sources and trust boundaries

| Source | P | Scope | Caveat |
|---|---|---|---|
| Public Go module proxy | P0 | Exact version ZIP, mod, info | Returned bytes require independent verification; response timestamps mutable. |
| Local imported artefacts | P0 | Explicit user-provided bytes | No trust assumed; record imported origin. |
| Local `go.sum` | P0 | User-selected expected hashes | Trust depends on user's baseline. |
| Configured checksum database | P0 | Public authenticated ZIP/mod hash records | Explicit trust root, authenticated log client and freshness policy. |
| deps.dev version API | P1 | Version-specific third-party metadata | Derived assertion, not a primary licence file. |
| Go vulnerability database/OSV | P2 | Advisory data observed at a date | Version match is not reachability or exploitability. |
| Version-pinned VCS/archival source | P2 | Source origin observations | Never infer exact source equivalence solely from URL/tag. |

### 8.2 Fetcher behaviour

1. Validate path/version, check private-module patterns and enforce explicit allowed source hosts before any request, including checksum/deps.dev requests.
2. Encode URL according to Go's proxy protocol; treat HTTP response bodies as hostile data. Permit HTTPS only by default; local fixture HTTP is test-only or explicitly configured. Validate redirect targets against egress policy on every hop. Prevent loopback, link-local, metadata-service and private network access by default, including DNS resolution/rebinding controls when operating as a service or consuming untrusted input.
3. Download only exact version endpoints; validate `.info` version against requested identity. Limit `.info` and `.mod` sizes before parsing. Cap archive download and decompressed bytes independently. Close body on error, propagate context cancellation, and use private temporary directories.
4. Retry only safe idempotent reads for selected transient errors, with capped exponential backoff and jitter; honour Retry-After. Treat not-found, prohibited, rate-limited, integrity failure and malformed responses differently. Do not fall back to an unknown host or disable verification automatically.
5. Record endpoint (without credentials), request time, response status, media type, byte digest and retry outcome. Network response headers are contextual evidence, not cryptographic proof. Redact tokens, URL userinfo, local paths and sensitive module names as policy requires.
6. Verify bytes before marking them available for trusted analysis. Quarantine invalid/mismatching artefacts by default or delete them; never overwrite a valid immutable record. A forensic export of unsafe evidence must be explicit and isolated.
7. Use conditional requests only for mutable metadata where appropriate; cached observations retain original collection time. Offline mode rejects all network operations including sumdb and external metadata.

### 8.3 Default engineering limits (proposed)

| Control | Initial setting |
|---|---|
| Network deadline | 30 seconds per metadata request; configurable 120 seconds for archives |
| HTTP redirects | At most 3, revalidate every target |
| Metadata response limit | 4 MiB, separate stricter limits per endpoint |
| ZIP limit | 100 MiB compressed and 250 MiB actual uncompressed by default; opt-in higher within official module constraints |
| Licence file read | 1 MiB per candidate by default, report skipped/oversized evidence |
| Candidate count | 500 per module; report truncation |
| Archive entries | 100,000; reject or report limit without partial pass |
| Batch workers | 4 globally, 2 per host, configurable |
| Rate | 2 requests/second per host default; adapt to published service policies |
| Cache size | 2 GiB default for local tool; explicit GC, no automatic deletion of referenced/pinned blobs |

These are product limits, not Go protocol maxima. The tool may be unable to analyse large valid modules under default budgets; mark `limit_exceeded`, not invalid module. Deterministic analysis records effective limits.

## 9. Integrity, trust and offline verification

### 9.1 Assurance dimensions

Use separate status fields instead of an aggregate confidence score.

| Dimension | Example states | What it establishes |
|---|---|---|
| Bytes | present, missing, corrupt, skipped | Availability of local data. |
| ZIP structure | valid, invalid, not_checked | Compliance with archive validation rules and read limits. |
| Go hash vs local baseline | match, mismatch, no_baseline | Agreement with supplied `go.sum` or policy pin. |
| Go hash vs authenticated sumdb | match, mismatch, unavailable, excluded_by_policy, not_checked | Agreement with an authenticated checksum record when verified. |
| Source origin | claimed, independently_correlated, unknown, conflict | Strength and scope of origin mapping; separate from hash. |
| Licence evidence | detected, ambiguous, missing, incomplete | Evidence about files, not legal conclusion. |
| Replay | reproduced, integrity_only, missing_inputs, unsupported_version, mismatch | What a reviewer independently reproduced. |

An authenticated sumdb match means content agrees with that log's record under a specified trust key/checkpoint. It does not establish safe code, publisher identity, actual build provenance or legal permission. A raw ZIP hash match proves equality of bytes to the expected digest, not identity of the party who supplied the expected digest.

### 9.2 Trust policy

- Use explicit trust root identifiers and the established Go sumdb client. Never trust a `/lookup` response because it was received over HTTPS alone; rely on the client to authenticate log notes and check the relevant record against the log. Preserve meaningful verification context, including the configured key identifier and checkpoint when available.
- A local `go.sum` pin and log record may disagree. Report both, fail a strict integrity policy, and require human review. Never update the baseline or select a preferred value silently.
- Respect private-module exclusion and configured `GONOSUMDB` policy where imported; do not disclose module names to public services. A sumdb outage is an unavailable observation, not proof of corruption and not a verified match. Do not treat a checksum read from an untrusted cache as independently authenticated.
- A signed manifest or evidence bundle proves who signed that bundle under a trusted key, not the underlying claims' truth. Signature verification is optional and separate from content integrity. Avoid inventing a signing format; consider DSSE/Sigstore only after consumer requirements.

### 9.3 Offline capability levels

| Level | Required inputs | Permitted conclusion |
|---|---|---|
| L0: report inspection | Manifest + claims | Inspect recorded assertions; cannot independently recompute absent files. |
| L1: bundle integrity | Manifest + referenced required blobs | Detect corruption relative to supplied manifest; manifest itself may be untrusted. |
| L2: deterministic replay | Required bytes, pinned analysis version/config and compatible verifier | Reproduce file hashes and licence observations; compare semantic IDs. |
| L3: independent checksum-log proof | Trusted public key, authenticated checkpoint, relevant inclusion/consistency evidence, expected hashes | Verify recorded log relation within stated checkpoint/freshness scope. P2 research until implemented and reviewed. |

P0 can support L0–L2. It must not market L3 merely because an online verification result was captured. If the sumdb library does not provide portable proof material in a suitable form, document the limitation and collaborate upstream rather than invent cryptography. Offline cannot establish current retraction or vulnerability status, nor detect later log equivocation without appropriate externally trusted checkpoints and consistency evidence.

## 10. Licence evidence and metadata reconciliation

### 10.1 Evidence discovery

Search root and relevant nested archive paths for recognised licence, copying, notice, copyright and attribution filenames and SPDX identifier signals in selected files. Candidate matching rules are versioned and case-aware; classify file roles independently from the licence detector. Avoid scanning arbitrary executable content. Preserve relative file paths, raw content digest, size, role, scope, and detection version. Full licence text may be included in an explicitly requested local bundle; public dataset exports default to hashes and references, subject to permission.

The detector may produce multiple candidate identifiers, matched text ranges and confidence signals (if provided by the detector). Do not manufacture confidence percentages if the engine does not supply them. Validate identifiers against a pinned SPDX list. Preserve nonstandard text as unidentified or a scoped `LicenseRef` only when the export specification and associated extracted text requirements are satisfied. A confidence score is not a legal conclusion. An SPDX header is a declaration scoped to the file, not necessarily to the entire module.

### 10.2 Handling ambiguity

| Case | Expected behaviour |
|---|---|
| MIT file at archive root | Report MIT as detected evidence at root; do not automatically conclude all files are MIT. |
| MIT and Apache-2.0 files | Preserve both; do not infer `AND` or `OR`. |
| Explicit `SPDX-License-Identifier: MIT OR Apache-2.0` | Record declared expression and exact scope; preserve separate detector observations. |
| Repository HEAD says MIT but ZIP contains Apache-2.0 | Report scope difference, not necessarily contradiction. |
| Two sources assert different licence IDs for same exact version and scope | Record comparable disagreement with source attribution and review suggestion. |
| No licence detected | Unknown/missing evidence, not public domain and not necessarily proprietary. |
| Proprietary/custom licence or text too large | Mark unidentified or incomplete, do not coerce to an SPDX identifier. |
| Nested module or copied root file | Record observed archive path; inheritance requires source corroboration. |
| Notice only | Preserve role and file evidence; no licence identifier invented. |

### 10.3 Claim comparison algorithm (design)

1. Normalise exact module path/version and typed predicate. Do not merge identities just because repository URLs match.
2. Determine semantic scope: module distribution, specific file, source revision, repository HEAD, build-selected module set, or observation time. Compare only compatible scopes and distinguish uncertain mapping.
3. Normalise identifiers with pinned standard vocabulary; keep raw values intact. A list of licences is not automatically equivalent to a logical expression.
4. Assign comparison status: `agreement`, `disagreement`, `scope_difference`, `not_comparable`, `insufficient_evidence`, or `source_unavailable`.
5. Attach supporting claim IDs, comparison rationale, detector versions and policy result. Do not silently overwrite disagreement.
6. Surface suggested manual review (inspect file, compare exact source revision, contact maintainer, or correct a source assertion). Never assert that a user is legally compliant or non-compliant solely from detection.

### 10.4 Mutable metadata

Retractions are declared by module authors in `go.mod` at an appropriate version and interpreted using Go's rules; a version's own historical `.mod` is not sufficient to know whether later versions retract it. A `latest` observation or external API can be time-bound and stale; keep controlling version and capture time. Distinguish deprecation from retraction, and not queried from none observed under a named policy. Advisory claims likewise record database snapshot/date and version match only; delegate actual source/binary analysis to govulncheck.

## 11. Evidence format and public data model

The following is a proposed format, not an established standard. Use JSON Schema draft 2020-12, typed Go structures and semantic validation. A versioned format is the central interoperability deliverable. Consider W3C PROV concepts where useful, but do not claim formal conformance without tests.

### 11.1 Entities

| Entity | Required content | Identity and mutability |
|---|---|---|
| Module | path, version, ecosystem, optional purl | Exact immutable version identity (expected content still requires verification). |
| Artifact | type, SHA-256, size, storage disposition | Content-addressed raw bytes; immutable. |
| Acquisition | source, observed_at, outcome, artefact reference, policy | Mutable time-bound observation. |
| Claim | subject, predicate, value, scope, source, support references | Semantic ID computed from canonical claim payload. |
| Observation | claim ID, acquisition/detector, observed_at, run ID | Append-only; multiple observations may support same claim. |
| Verification | check, expected/actual, trust root, result, reason | Scoped to input artefacts and policy. |
| Comparison | claim IDs, comparison status, rationale | Derived deterministic result. |
| Run | tool version, config digest, limits, input, started_at, completion status | Time-bound provenance; separate from semantic hash. |
| Policy result | policy ID, outcome, finding IDs, exceptions | Separate from factual observations. |
| Bundle | schema version, manifest, required/optional blobs, digest | Portable artifact; can contain multiple module records. |

### 11.2 Example report

Illustrative JSON with fictional module names, dates and placeholder digests; not a schema-valid production bundle. Real SHA-256 digests must contain 64 lowercase hexadecimal characters, real `h1` values must be valid base64 digests, and all references must resolve.

```json
{
  "schema_version": "0.1.0",
  "module": {
    "ecosystem": "go",
    "path": "example.org/demo",
    "version": "v1.4.0",
    "purl": "pkg:golang/example.org/demo@v1.4.0"
  },
  "run": {
    "tool_version": "0.1.0",
    "config_digest": "sha256:<configuration digest>",
    "observed_at": "2026-12-24T00:00:00Z",
    "mode": "online",
    "completion": "complete"
  },
  "artifacts": [
    {
      "id": "sha256:<zip digest>",
      "kind": "module_zip",
      "size_bytes": 42000,
      "go_h1": "h1:<base64 digest>",
      "disposition": "embedded",
      "source": "configured_public_proxy"
    }
  ],
  "verifications": [
    {
      "check": "sumdb_zip_hash",
      "artifact_id": "sha256:<zip digest>",
      "status": "match",
      "trust_root_id": "configured_sumdb_key",
      "offline_proof_included": false
    }
  ],
  "claims": [
    {
      "id": "sha256:<claim digest>",
      "predicate": "license.detected",
      "subject": "example.org/demo@v1.4.0",
      "scope": {"kind": "archive_file", "path": "LICENSE"},
      "value": {"spdx_candidates": ["Apache-2.0"]},
      "evidence": ["sha256:<license file digest>"],
      "source": {"kind": "detector", "id": "pinned_detector"}
    }
  ],
  "license_conclusion": "NOASSERTION",
  "comparisons": [],
  "limitations": ["checksum_log_proof_not_portable"],
  "replay_level": "L2"
}
```

### 11.3 Determinism and IDs

- Define a canonical semantic projection for each claim. Include schema major version, module identity, predicate, normalised typed value, semantic scope, detector identity/configuration when relevant, and sorted content references. Exclude wall-clock observation timestamp, run ID, progress text and local absolute paths. Include mutable values in the projection but record observation time separately so repeats are distinguishable in observations.
- Use a documented canonical JSON scheme (evaluate RFC 8785 and a maintained implementation). Restrict numeric domain to safe interoperable values, use strings for exact large integers if required and define array ordering per field. Set-like arrays sorted by stable key; semantically ordered arrays retain order. Reject duplicate keys, invalid UTF-8, unknown required fields and invalid references. Never sign a different serialization from the one verified.
- Hash canonical claim payload with SHA-256 and prefix `sha256:`; avoid self-referential IDs by excluding ID from its payload. The whole bundle also has a separate manifest digest. An acquisition may refer to the same artifact as another acquisition, but retain distinct timestamps and source metadata.
- Semantic replay compares a sorted set of expected claim IDs and verifies raw content references. A byte-for-byte identical run envelope is not expected because timestamps and operational observations vary. A deterministic snapshot export pins source observations, software and configuration; it does not promise identical live API responses.

### 11.4 Schema evolution

Use semantic versioning for the public schema independently from CLI releases. Additive optional fields are permitted in minor releases; incompatible scope or verification semantics require a new major version. Readers reject unsupported major versions, preserve known extension fields according to the documented policy, and never silently downgrade assurance. Publish changelog, migration guides and sample bundles for every public schema version. Avoid dynamically executing code from bundle schemas.

## 12. Library API and module structure

The core package should expose typed interfaces for collection and replay. These signatures are conceptual, deliberately not implementation code. Establish package names after validating name availability and upstream integration direction.

```text
Inspector.Inspect(ctx, ModuleRef, InspectOptions) -> Report, error
InventoryReader.Read(ctx, Reader, InventoryOptions) -> Inventory, error
ArtifactSource.Acquire(ctx, ModuleRef, ArtifactKind) -> Acquisition, error
ChecksumVerifier.Verify(ctx, ModuleRef, ArtifactRef, TrustPolicy) -> Verification, error
LicenseDetector.Analyze(ctx, BoundedFileSet, DetectorConfig) -> Claims, error
ClaimComparator.Compare(ClaimSet, CompareOptions) -> Comparisons
BundleStore.Export(ctx, ReportSet, ExportOptions, Writer) -> Manifest, error
BundleVerifier.Verify(ctx, Reader, VerificationOptions) -> ReplayResult, error
PolicyEngine.Evaluate(ReportSet, Policy) -> PolicyResult
```

Contract rules:

- Context cancellation must propagate through network, decompression, storage and batch operations. Limit CPU-heavy detector calls; if an existing detector cannot be cancelled, isolate or bound its input and document the limitation.
- Partial reports return typed status and diagnostics. Never conflate a recoverable source failure with a clean result. Fatal integrity errors must not produce a success verdict.
- Source adapters implement a common interface but report their coverage; the core never assumes all adapters can supply all predicates. No `any`/untyped JSON as the internal domain model except explicitly preserved opaque external responses.
- Externally fetched input must not instantiate arbitrary plugin code. P0/P1 support compiled-in adapters and configuration only; no remote plugin download.
- Do not expose mutable internal slices/maps across concurrent callers. Pass immutable input snapshots or copies. Document ownership and lifecycle for streams and files.

## 13. CLI and configuration specification

### 13.1 Commands

These examples describe a target developer experience; the commands do not exist yet.

```sh
# Inspect an explicit public module version
moduleevidence inspect golang.org/x/mod@v0.22.0 --format table

# Compare acquired hashes against an explicit trusted local baseline
moduleevidence inspect golang.org/x/mod@v0.22.0 --go-sum ./go.sum --out report.json

# Export a full locally shareable evidence bundle (subject to rights)
moduleevidence inspect golang.org/x/mod@v0.22.0 --bundle full --out module.bundle

# Inspect previously downloaded archive files without network
moduleevidence inspect golang.org/x/mod@v0.22.0 --offline --zip ./module.zip --mod ./module.mod

# Verify bundle bytes and replay the pinned analysis offline
moduleevidence verify module.bundle --offline --replay

# P1: import selected module metadata captured by a trusted Go invocation
moduleevidence inventory --input selected-modules.json --go-sum ./go.sum --out inventory.json
moduleevidence collect --inventory inventory.json --out evidence.bundle

# P1: compare two captures (no live fetch required)
moduleevidence diff before.bundle after.bundle --format json
moduleevidence policy check after.bundle --policy policy.yaml --baseline before.bundle

# P1: attach evidence to an existing BOM using exact component identity
moduleevidence enrich input.cdx.json --evidence evidence.bundle --out enriched.cdx.json

# P1: bounded public data generation
moduleevidence dataset build --manifest corpus.json --out dataset/
moduleevidence dataset validate dataset/

# Local cache lifecycle
moduleevidence cache status
moduleevidence cache gc --dry-run
moduleevidence version
```

### 13.2 Flags and output rules

| Flag | Behaviour |
|---|---|
| `--offline` | No network of any kind; fail or mark missing evidence when inputs insufficient. |
| `--config` | Explicit config file; report digest of effective non-secret configuration. |
| `--format table\|json\|jsonl` | Structured stdout; progress and errors go to stderr. |
| `--out` | Atomic output file, no accidental overwrite unless explicitly requested. |
| `--go-sum` | User-supplied local baseline, separate ZIP and mod pins. |
| `--bundle minimal\|full` | Minimal report/digests; full includes explicitly permitted bytes and reproducible replay inputs. |
| `--strict` | Named documented policy (not blanket interpretation of legal compliance). |
| `--max-bytes`, `--timeout`, `--workers` | Bounded resource settings, included in run metadata. |
| `--allow-host` | Explicit egress allowance; never implicitly trust a URL from package metadata. |
| `--no-color` | Accessible log output without reliance on colour. |

Precedence: flags > explicitly selected config file > documented defaults. Environment support limited to explicitly documented variables. Never read arbitrary project config from untrusted dependency directories. Do not print secrets when displaying configuration.

### 13.3 Example policy configuration

```yaml
# Conceptual configuration, not an existing CLI contract.
version: 1
network:
  public_only: true
  allowed_hosts:
    - proxy.golang.org
    - sum.golang.org
    - api.deps.dev
  workers: 4
  requests_per_second_per_host: 2
  timeout_seconds: 30
  private_patterns: [] # Merge explicitly supplied private namespace patterns.
verification:
  require_authenticated_public_sumdb: true
  fail_on_hash_mismatch: true
  require_offline_replay: false
license:
  detector: approved-pinned-detector
  unknown: review
  same_scope_disagreement: review
  missing_notice: report
export:
  include_source_archives: false
  include_license_text: false
  redact_local_paths: true
  telemetry: false
```

A policy exception contains stable finding ID or narrowly scoped predicate/subject, reason, author/owner, date and expiry. Unknown evidence cannot be relabelled as verified; policy may explicitly accept the limitation. A baseline compares stable semantic findings, not just counts. P0 policy may be limited to integrity mismatch handling; advanced expressions are P1.

### 13.4 Exit codes

| Code | Meaning |
|---:|---|
| 0 | Completed and passed selected policy; unknowns may still be explicitly reported if permitted. |
| 1 | Internal/unexpected error. |
| 2 | Invalid arguments or configuration. |
| 3 | Policy violations (e.g., required evidence unavailable). |
| 4 | Integrity failure, tampering or invalid evidence bundle. |
| 5 | Collection incomplete due to operational or limit errors, where no stronger failure exists. |

For batches, precedence is integrity failure > internal error > incomplete > policy failure > success (argument errors occur before execution). Always write a structured summary if safe; specify exact precedence in CLI tests. Do not hide partial failures in a successful exit. SIGINT handling should follow documented platform conventions.

### 13.5 Illustrative terminal report

```text
MODULE       example.org/demo@v1.4.0
ZIP          format valid; content hash matches authenticated log
MOD          local baseline absent; log comparison unavailable
LICENSE      LICENSE: Apache-2.0 (detected, file scope)
NOTICE       NOTICE: present (digest recorded)
CLAIMS       1 detected claim, 1 external version-level assertion
COMPARISON   scope difference; no automatic contradiction asserted
OFFLINE      L2 available with full permitted bundle; L3 not included
POLICY       review required (module manifest verification incomplete)
```

This fictional output intentionally shows partial assurance; it is not a live result or legal conclusion.

## 14. Integration with existing standards and tools

### 14.1 SPDX and CycloneDX

Use existing BOM parsers and validators. Select a supported exchange version based on integrator needs (e.g., SPDX 2.3 JSON, CycloneDX 1.6 JSON initially). Publish mapping and lossiness notes. A sidecar is the default because BOM formats differ in how they represent evidence and a lossy export must not alter the original record.

| ModuleEvidence field | Candidate mapping | Constraint |
|---|---|---|
| Exact Go identity | purl, component version, external references | Use validated purl; match exact version and replacement scope. |
| ZIP raw SHA-256 | Artifact-specific hash or external evidence reference | Do not label as executable hash or Go `h1`. |
| Go `h1` | Namespaced property or sidecar | Not a raw file hash; avoid placing in unsupported hash field. |
| File-scoped detected licence | CycloneDX licence evidence / SPDX file information where supported | Do not promote detections to declared/concluded licence automatically. |
| Explicit declaration | Appropriate declared licence field if scope matches | Preserve exact expression and source. |
| Unknown conclusion | SPDX `NOASSERTION` where applicable | Never misuse `NONE` as unknown. |
| Conflict and provenance | External reference or namespaced sidecar | Preserve original claim IDs; do not squeeze into an inaccurate standard field. |

An enrichment operation must preserve unrelated existing BOM data, document field conflicts, avoid duplicate components and fail closed if it would invalidate the selected format or break existing signatures. Do not silently rewrite an already signed BOM; output a separate enrichment artifact or explicitly invalidate/re-sign via a separate authorised process. Validate output against official schemas and test with at least one downstream parser. Do not claim SPDX/CycloneDX certification unless obtained.

### 14.2 Public library and upstream integration

Prioritise one upstream integration attempt rather than four partially maintained connectors. Candidate consumers: cyclonedx-gomod, go-licenses, deps.dev or Ecosyste.ms, AboutCode. A useful outcome may be a merged bug fix, shared schema mapping, public dataset ingestion proof-of-concept or documented review. Maintainer acceptance is outside the project's control; do not make a third-party merge a guaranteed milestone. Document independently runnable integration samples as fallback.

### 14.3 CI workflow

Start with a minimal CLI recipe using pinned tool versions and checksums. CI compares an explicitly selected trusted dependency inventory or report from the base revision with the new one. Publish JSON and human-readable summaries; never upload private module names or source archives by default. For fork PRs, use least-privilege tokens, no `pull_request_target` execution of untrusted code, no secrets exposed to PR content, no unrestricted network, and no arbitrary scripts extracted from artifacts. Introduce a reusable GitHub Action only after CLI stability; provide generic shell instructions for other CI platforms. SARIF is optional P2 if a concrete actionable rule mapping is useful; not every metadata claim is a code-scanning alert.

## 15. Threat model, privacy and safety

### 15.1 Assets and attackers

Assets: local source and private module names, credentials, trust roots, module archives, licence evidence, user-supplied baselines, cached claims, report integrity, CI runners and public dataset reputation. Adversaries may control a dependency repository, proxy response, bundle, archive entry, external API, local cache or untrusted PR. They may try to forge evidence, exfiltrate metadata, exhaust resources, confuse licence conclusions or cause command execution.

| Threat | Mandatory mitigation | Verification |
|---|---|---|
| ZIP slip, path collision, symlink or malformed archive | Validate via x/mod; never blindly extract; deny unsafe paths and irregular entries; stream with caps. | Crafted fixture and fuzz tests. |
| Decompression bomb | Limit compressed and actual decompressed bytes, entries, per-file reads and timeout. | Controlled high-expansion fixture aborts safely. |
| Forged checksum lookup | Authenticated sumdb client and configured trust root; separate raw and Go hashes. | Wrong-key, malformed-log and mismatch fixtures. |
| SSRF or credential leakage | Explicit egress policy; redirect/DNS checks; no inherited secrets or arbitrary source URLs. | Local test server and denylist/allowlist tests. |
| Private module leakage | Classify private paths before any external calls; redact outputs; local-only import. | Request recorder proves zero outbound requests. |
| Cache poisoning | Recompute digests on read, atomic writes, safe ownership/permissions; never trust cache metadata alone. | Tamper and concurrent-writer tests. |
| Malicious report / JSON ambiguity | Strict limits, schema validation, duplicate-key rejection, reference closure, no dynamic plugin execution. | Malformed, oversized and unsupported schema tests. |
| Licence misclassification | Version-pinned detector, scope and uncertainty, no forced conclusion. | Reviewed synthetic and public cases; unknown result accepted. |
| Misleading provenance | Keep observation, verification and attestation separate; preserve mismatches. | Cross-scope and signed-untrusted-input tests. |
| Dependency executes code | No build, tests, git hooks, generated files or downloaded code execution in collector. | Instrumented fixture with tripwire remains unexecuted. |
| Destructive cache cleanup | Restrict to owned directory, reference-aware dry-run, lock and validate paths. | Symlink and concurrent-reader cleanup tests. |
| Dataset leaks or unlawful redistribution | Metadata-only default, data-rights review, consent where needed, redaction and takedown/correction process. | Publication manifest and independent review. |

### 15.2 Security controls

- No telemetry by default. Network activity only for explicitly selected collection; offline has a hard deny. No third-party hosted processing requirement.
- File permissions restrictive for local evidence and temporary files; no password/token logging. Use test credentials only in fixtures. Support cancellation and cleanup of unfinished files.
- Do not rely on user-provided HTML or licence text as executable instructions. Escape text in human-readable/HTML output, neutralise control sequences and avoid rendering arbitrary markup.
- For the tool's own releases, use dependency scanning, `govulncheck`, race checks, fuzzing, review of high-risk parsers and pinned CI actions. Produce checksums and, if appropriate, signed release provenance with a standard tool. Do not conflate releasing a signed binary with verifying every dependency.
- Publish `SECURITY.md` with a private reporting route, supported versions, response expectations and coordinated disclosure. Security incidents pause release until critical findings are remediated or explicitly triaged by maintainers.

## 16. Local storage, bundles and reproducibility

### 16.1 Directory layout

```text
$XDG_CACHE_HOME/moduleevidence/     # Use platform-appropriate cache path
  blobs/sha256/ab/<full-digest>
  manifests/<manifest-digest>.json
  index/                          # Optional rebuildable index
  tmp/                            # Private, unique per run
  locks/

bundle/
  manifest.json
  reports/<report-id>.json
  blobs/sha256/<digest>           # Required/optional depending on profile
  schema-version.txt
  README.txt                     # Capabilities, limitations, usage and rights
```

Choose a simple directory bundle plus optional safe tar/ZIP container after validating archive handling. Manifest lists media type, size, digest, required/optional status and role of each blob. Paths derive from validated digests, never arbitrary manifest paths. A full replay bundle may include the original module ZIP or all inputs needed for the declared replay, with explicit redistribution restrictions; a minimal bundle cannot reproduce absent bytes. The format must not require contacting the original hosting service to verify local bytes.

### 16.2 Storage lifecycle

Use temporary write, flush/close, validate digest and atomic rename on the same filesystem. Publish manifest only after required blob writes complete. Use lock or atomic compare-create for parallel fetches. Index is an optimisation; manifests and blobs are source of truth. Garbage collection identifies references, respects pinned bundles, coordinates with active readers, and defaults to dry-run. Failed downloads may be logged separately with no completed trust assertion. Document disk quotas, crash recovery and migration.

### 16.3 Reproducibility requirements

- Pin detector version, rule configuration, SPDX list and canonicalisation version; record input archive digest and exact module reference.
- Replay mode reads recorded observations and blobs; it must not refresh mutable external metadata or regenerate a different observation time as if it were original.
- For reproducible reference dataset runs, separate capture of network responses from deterministic transformation. If original data cannot be redistributed or remains unavailable, document what can be independently reacquired and what cannot.
- Report integrity of a bundle relative to its supplied manifest separately from authenticity of that manifest. Optionally pin expected manifest digest out of band.

## 17. Public reference dataset and quality research

### 17.1 Why publish data?

CodeSupply is a metadata infrastructure programme, not simply a CLI tooling fund. A reusable, rights-reviewed corpus and version-scoped evidence records may be the most important public-good contribution. The project should integrate with existing catalogs where practical and avoid presenting its dataset as a complete ecosystem inventory.

### 17.2 Corpus design

Use a three-tier strategy, with versioned manifests and explicit sampling method:

| Tier | Target | Purpose |
|---|---:|---|
| Synthetic fixtures | At least 35 | Known expected outputs for malformed archives, nested modules, ambiguous licences and privacy. |
| Hand-reviewed public module versions | 30–50 | Ground truth for specific observations (file path/hash, explicit declaration, scope); not legal rulings. |
| Bounded public metadata snapshot | 200–500 module versions | Coverage, reproducibility, source disagreements, performance and integration proof. |

Select exact versions from several open-source projects and historically changing versions, including nested module and major suffix cases, pseudo-versions, legacy manifests and ordinary modules. Sample from a fixed manifest with documented selection rationale. Use a random or reproducibly stratified subset of a defined population if claiming rates; a deliberately selected edge-case set cannot estimate ecosystem-wide prevalence. Include ordinary negative controls to avoid overstating discrepancy frequency.

### 17.3 Dataset record fields and publication

Every record includes module path/version, artifact hashes, claim IDs, source and scope, detector version, acquisition timestamp, completeness, verification status, unresolved conflicts and dataset schema version. Publish NDJSON plus a manifest, checksums, data dictionary, versioned changelog, sample queries and reproducibility instructions. Use an open data licence compatible with upstream rights for original metadata (e.g., CC0 or CC BY only after review). Do not grant rights to upstream copyrighted source text, licence files or third-party metadata that the project does not possess. Avoid raw source archives and personal data in public exports. Record provenance and attribution terms per source and exclude nonredistributable fields. No public scraping of private modules.

### 17.4 Quality measures

- Coverage: number of successfully collected eligible versions / attempted versions; separate exclusions and source failures.
- Reproducibility: identical semantic claims / replayable claims on frozen inputs, with exact denominator and failure causes.
- Evidence completeness: fraction of applicable claims that include resolvable supporting references; report digest-only and full-byte coverage separately.
- Discrepancy rate: comparable same-scope disagreements / comparable pairs, not all pairs. Track scope differences and unavailable sources separately.
- Detector agreement on reviewed cases: compare against manually labelled file observations; record disagreement and uncertain labels, not absolute licence correctness.
- Reviewer task time: compare a small controlled manual workflow with ModuleEvidence; report participants, limitations and median time rather than invented savings.

Include correction process and machine-readable supersession records. Do not erase historical observations when a source changes; mark withdrawn or corrected claims with explanation and date. Use an independently reproducible evaluation script and avoid describing synthetic findings as real-world defects.

## 18. Testing strategy and acceptance matrix

### 18.1 Test layers

- Unit: module identity parsing, escaping, hash operations, canonical IDs, detector mapping, policy logic, scope comparison and schema validation.
- Contract: mock module proxy and checksum service, golden versioned external API responses, archive input bounds, deterministic JSON export and BOM mapping. Use synthetic trust keys in tests, never production credentials.
- Integration: local HTTP fixtures, known Go toolchain test vectors, module cache isolation, filesystem cancellation and concurrent writes. Separate scheduled opt-in public network tests from deterministic offline CI.
- Fuzz: module identity and URL construction, ZIP metadata/path handling, bounded parsing, JSON duplicate fields, report reference graph and policy input. Preserve crashing inputs as regression fixtures.
- End-to-end: inspect, export, replay, tamper, diff, policy, dataset and SBOM workflows in a clean environment with network disabled for replay.
- Security: least privilege, private paths, hostile archives, redirects, cache poisoning and secret redaction.
- Compatibility: supported Go releases and Linux/macOS/Windows for core local CLI; explicitly state unsupported features/platforms. Race detector on supported platform.

### 18.2 Acceptance scenarios

All tests below are proposed; no results have been measured. P0 tests gate first release; P1 tests gate pilot/stable release.

| ID | Phase | Scenario | Pass criteria |
|---|---|---|---|
| T01 | P0 | Valid exact semver module | Identity retained and canonical protocol URLs produced. |
| T02 | P0 | Uppercase path | Official escaping preserved; no lowercase conflation. |
| T03 | P0 | Major version suffix mismatch | Rejected before network. |
| T04 | P0 | Pseudo-version and pre-release | Valid forms accepted; invalid forms rejected. |
| T05 | P0 | Floating ref or traversal | Rejected; zero outbound requests. |
| T06 | P0 | Proxy `.info` version mismatch | Explicit error; no verified report. |
| T07 | P0 | ZIP with valid module prefix | Structure valid and expected content hash matched. |
| T08 | P0 | Same content, different ZIP encoding | Same h1; raw SHA-256 differs. |
| T09 | P0 | Changed file content | Go hash mismatch against known baseline. |
| T10 | P0 | Separate `.mod` hash | Matches Go reference fixture. |
| T11 | P0 | Local ZIP and mod pins | Independent checks, including missing pin. |
| T12 | P0 | Authenticated sumdb record | Matching hashes accepted with trust context. |
| T13 | P0 | Invalid log key or malformed lookup | Authentication failure, never marked verified. |
| T14 | P0 | Sumdb unavailable | Unknown/unavailable; strict policy fails if required. |
| T15 | P0 | Local pin conflicts with log | Both retained; strict integrity failure. |
| T16 | P0 | Private module request | No request to proxy, sumdb or external metadata. |
| T17 | P0 | ZIP path traversal | Rejected; no files outside temp directory. |
| T18 | P0 | Duplicate/case-colliding archive paths | Rejected according to Go ZIP constraints. |
| T19 | P0 | Oversized compressed/decompressed archive | Abort with resource-limit status. |
| T20 | P0 | Malformed archive headers | Safe error, no panic. |
| T21 | P0 | Nested module with observed root licence | Scope recorded; inheritance not assumed. |
| T22 | P0 | Multiple licence files | All bounded candidates preserved; no invented expression. |
| T23 | P0 | Explicit SPDX OR expression | Declared expression and scope preserved. |
| T24 | P0 | Unknown/custom licence | Explicit unidentified evidence; no fake SPDX ID. |
| T25 | P0 | Notice without licence text | Notice evidence recorded separately. |
| T26 | P0 | Missing licence file | Unknown/missing, not public domain. |
| T27 | P0 | Candidate limit exceeded | Mark incomplete, never clean report by omission. |
| T28 | P0 | Same frozen inputs, repeated analysis | Identical semantic claim IDs. |
| T29 | P0 | Different observation timestamps | Stable claim ID; distinct observations. |
| T30 | P0 | Full bundle replay offline | Zero network and reproducible deterministic claims. |
| T31 | P0 | Minimal bundle missing bytes | Report L0/L1 only as applicable, not L2. |
| T32 | P0 | Tampered blob or manifest pin mismatch | Integrity failure and nonzero exit. |
| T33 | P0 | Manifest with missing reference/duplicate key | Rejected safely. |
| T34 | P0 | Unsupported schema major version | Clear incompatibility, no silent fallback. |
| T35 | P0 | Malicious redirect | Request blocked by policy. |
| T36 | P0 | Interrupted fetch / partial write | No published complete manifest. |
| T37 | P0 | Parallel identical download | Valid deduplicated cache; no corrupted index. |
| T38 | P0 | Terminal escape sequence in input | Safely escaped, no terminal injection. |
| T39 | P1 | go.sum contains unused versions | Inventory includes only imported selected graph. |
| T40 | P1 | Remote replacement | Original and effective identity explicitly distinguished. |
| T41 | P1 | Local replacement / vendor mode | Unsupported/public verification not claimed; paths redacted. |
| T42 | P1 | Workspace replacement | Scope preserved; no misleading selected graph. |
| T43 | P1 | Versioned vs HEAD assertion | Scope difference, not automatic conflict. |
| T44 | P1 | Comparable licence disagreement | Both claims and rationale retained. |
| T45 | P1 | External API rate limited | Retry bounded; primary local evidence preserved. |
| T46 | P1 | Later retraction observation | Captures controlling version/time; no timeless status. |
| T47 | P1 | Diff introduces changed module | Old/new exact identities and evidence differences listed. |
| T48 | P1 | Expired policy exception | Exception no longer suppresses finding. |
| T49 | P1 | Existing BOM with matching component | Valid enrichment or lossless sidecar. |
| T50 | P1 | Unrelated BOM components / signed input | Preserved; signature not silently invalidated. |
| T51 | P1 | Batch partially unavailable | Resumable partial manifest and correct exit status. |
| T52 | P1 | Public dataset rights/redaction audit | No unapproved raw archives, secrets or private names. |
| T53 | P1 | Cache GC while bundle pinned | Referenced artifacts survive; dry-run accurate. |
| T54 | P1 | CI on untrusted PR | No privileged secrets or unrestricted egress. |
| T55 | P1 | Public library example | Runs against fixtures without CLI invocation. |
| T56 | P2 | Offline checksum proof with wrong root | Fails independent verification; no L3 claim. |

### 18.3 Release test gates

- All applicable acceptance cases pass on required CI platforms, or supported-platform limitations are documented and approved before release.
- Aim for at least 80% statement coverage on core identity, evidence and comparison packages; focus on meaningful negative-path coverage rather than overall percentage. Run race detection and fuzz smoke checks in CI, longer campaigns locally or scheduled.
- Zero unresolved critical/high-severity security findings in shipped scope unless responsibly documented with mitigation and explicit maintainer decision; no known silent false verification.
- Test reproducibility on two clean environments with the same fixture data, pinned versions and configuration.
- Publish known limitations and unsupported cases, including failures discovered during pilot review.

## 19. Performance and reliability targets

Measure on declared hardware (e.g., 4 CPU cores, 8 GiB RAM, SSD), tool version and corpus. Separate cold network collection from warm-cache and offline replay. These are hypotheses, not benchmark claims.

| Metric | Initial target | Measurement |
|---|---|---|
| Offline replay of small fixture | Under 1 second for module archive up to 1 MiB, excluding startup setup | 20 iterations, median and p95. |
| Warm-cache inspection | Under 2 seconds for typical small module | Fixed sample and machine; record detector time. |
| Batch 100 small module versions | Bounded workers, peak RSS below 512 MiB (calibrate) | Local fixture proxy; record total bytes. |
| Semantic determinism | 100% for frozen supported inputs | Compare sorted claim IDs. |
| Tamper detection | 100% for fixture modifications under threat model | Negative tests; no claim about all possible attacks. |
| Network retry | Finite retries and context deadline | Fault injection via httptest. |
| Public dataset completeness | Report every attempted record, including failures | Manifest reconciliation. |

Avoid storing every archive in memory simultaneously. Stream bounded reads; cap parallelism; enforce request budget. Collect benchmarks with `go test -bench` and `-benchmem`, CPU/memory profiling on synthetic data. Optimise only demonstrated bottlenecks. A partial result with clear diagnostics is preferable to an unbounded retry or silent missing evidence.

## 20. Repository structure, engineering conventions and tooling

Proposed layout (not created by this specification):

```text
moduleevidence/
  cmd/moduleevidence/           # Entrypoint
  evidence/                     # Small stable public Go API and types (when ready)
  internal/
    cli/                        # Flags, formatting, exit codes
    identity/                   # Module path/version validation, purl
    inventory/                  # Selected module input and scope
    acquire/                    # Network and local input policies
    acquire/proxy/              # Go proxy protocol
    acquire/depsdev/            # Optional version metadata adapter
    integrity/                  # Artifact and Go h1 verification
    integrity/sumdb/            # Authenticated log integration
    archive/                    # Safe ZIP reading and limits
    license/                    # File candidate discovery, detector adapter
    claims/                     # Typed observations and comparison
    canonical/                  # Canonical data projection and hashing
    store/                      # Local content-addressed store
    bundle/                     # Manifest, export, import, replay
    policy/                     # Evaluation and exception handling
    report/                     # Table, JSON, JSONL
    export/                     # SBOM sidecar / one standards adapter
    dataset/                    # Bounded public corpus tooling
  schema/                       # Published JSON Schema and versioned examples
  testdata/
    modules/                    # Synthetic module artifacts, explicit licences
    proxy/                      # Deterministic HTTP responses
    sumdb/                      # Synthetic log and trust roots
    metadata/                   # Versioned external API fixtures
    bundles/                    # Valid/invalid schema and replay examples
    sbom/                       # Standard-format input/output fixtures
  corpus/
    manifests/                  # Version-pinned public module sample
    methodology.md
    RIGHTS.md
  examples/
    basic-inspection/
    offline-audit/
    dependency-review/
    sbom-enrichment/
  docs/
    architecture/
    evidence-format/
    trust-model.md
    privacy.md
    limitations.md
    integrations.md
  .github/workflows/            # CI, scheduled checks and release
  README.md
  LICENSE
  NOTICE                        # If applicable
  CONTRIBUTING.md
  CODE_OF_CONDUCT.md
  SECURITY.md
  GOVERNANCE.md
  MAINTAINERS.md
  CHANGELOG.md
  go.mod
  go.sum
```

### 20.1 Engineering conventions

- Small cohesive packages; dependencies flow from command/adapters to domain types, not the reverse. Prefer the standard library where it meets requirements. Avoid global mutable configuration and hidden network access.
- Run `gofmt`, `go vet`, `go test`, race checks and dependency vulnerability analysis. Document linter configuration if adopted. Tests must not depend on live external APIs by default.
- Every public API has example or documentation explaining error, context, ownership and trust semantics. Stable schema changes require architecture decision record (ADR) and compatibility tests.
- Every PR should state problem, expected behaviour, tests, known limitations and relevant provenance/rights changes. Review high-risk changes (network, archive, verification, policy) with an additional reviewer where feasible. Enforce required checks, branch protection and release access controls.
- Never publish private fixture credentials. Keep security-sensitive configuration outside source control. Third-party test data must have appropriate rights; prefer synthetic fixtures.
- Human-authored implementation and review processes must meet the terms of any applicable fund. AI-generated pre-existing material must not be represented as independently human-authored work.

### 20.2 Architecture decision records to write independently

| ADR | Decision | Key alternatives |
|---|---|---|
| ADR-001 | Standalone vs upstream integration | Existing metadata pipeline, CLI library, shared corpus only |
| ADR-002 | Go module identity semantics | Explicit canonical version vs convenience resolver |
| ADR-003 | Checksum log integration | x/mod client vs isolated official Go tool; proof availability |
| ADR-004 | Detector and licence evidence | licensecheck, existing Go detector, optional ScanCode ingestion |
| ADR-005 | Evidence format | Existing SBOM evidence model vs minimal interoperable sidecar |
| ADR-006 | Canonicalisation | RFC 8785-compatible implementation vs constrained custom projection |
| ADR-007 | Local store and bundle format | Directory, tar, ZIP; content-addressing and safe extraction |
| ADR-008 | Public dataset rights | Metadata-only export vs redistribution of permitted artifacts |
| ADR-009 | Project inventory | Imported selected graph vs opt-in constrained Go invocation |
| ADR-010 | Release compatibility and signing | Pinned schema, supported Go versions, verifiable release artifacts |

## 21. Engineering backlog and dependencies

Effort estimates use focused engineering days, excluding substantial upstream wait time, learning time and independent external review. They are rough and should be re-estimated after a proof of concept. The backlog is a candidate planning structure, not approved funded work. A solo developer should reduce scope rather than rush verification.

| Task | Phase | Work item | Dependency | Effort (days) | Done when |
|---|---|---|---|---:|---|
| ME-01 | Discovery | Reproduce nested-module and historical licence cases | — | 2 | Version-pinned reproduction and expected/actual evidence published. |
| ME-02 | Discovery | Compare three existing tools | ME-01 | 3 | Same corpus and flags; overlap/gap table with reproducible commands. |
| ME-03 | Discovery | Interview potential users and upstream teams | ME-02 | 3 | Feedback log and decision on standalone vs contribution; no invented endorsements. |
| ME-04 | Discovery | Decide name, licence, scope and trust model | ME-03 | 1 | Human-authored ADRs and project scope approved. |
| ME-05 | P0 | Initialise Go repository and CI | ME-04 | 1 | Tests and lint checks run on clean repository. |
| ME-06 | P0 | Define typed module identity | ME-05 | 1 | Canonical version, path-major and escaping tests. |
| ME-07 | P0 | Define domain model and initial schema | ME-06 | 2 | Valid sample, strict schema and reference validation. |
| ME-08 | P0 | Implement privacy and egress policy | ME-06 | 2 | Private pattern and redirect tests pass. |
| ME-09 | P0 | Implement bounded HTTP client | ME-08 | 2 | Context, retry, deadlines and limits tested. |
| ME-10 | P0 | Implement Go proxy adapter | ME-09 | 2 | Exact endpoint fixture tests for info/mod/ZIP. |
| ME-11 | P0 | Implement local artifact import | ME-07 | 1 | Explicit file input; offline requests prohibited. |
| ME-12 | P0 | Implement safe ZIP validation and reading | ME-10 | 3 | Traversal, size and malformed archive tests. |
| ME-13 | P0 | Compute raw SHA-256 and Go ZIP h1 | ME-12 | 2 | Reference hashes and differently encoded ZIP cases pass. |
| ME-14 | P0 | Compute `.mod` hash and compare manifest scope | ME-10 | 2 | Separate hashes and legacy manifest fixture. |
| ME-15 | P0 | Parse trusted local go.sum pins | ME-13, ME-14 | 1 | Exact identity and separate hash entries handled. |
| ME-16 | P0 | Integrate authenticated checksum client | ME-08, ME-13, ME-14 | 4 | Synthetic signed log success/failure and privacy tests. |
| ME-17 | P0 | Record integrity verdicts and trust context | ME-15, ME-16 | 2 | Distinct unknown, mismatch, local and authenticated results. |
| ME-18 | P0 | Discover licence and notice candidates | ME-12 | 2 | Bounded traversal and candidate limit fixtures. |
| ME-19 | P0 | Evaluate and integrate existing licence detector | ME-18 | 3 | Pinned configuration, scope and uncertain detections. |
| ME-20 | P0 | Capture declared SPDX expressions | ME-19 | 1 | File scope and expression validation tests. |
| ME-21 | P0 | Define semantic claim IDs and canonicalisation | ME-07 | 3 | Cross-run deterministic hashes and malformed JSON tests. |
| ME-22 | P0 | Build typed report assembly | ME-17, ME-20, ME-21 | 2 | Partial and complete reports valid, provenance retained. |
| ME-23 | P0 | Build content-addressed local store | ME-13 | 3 | Atomic writes, digest recheck and concurrent test. |
| ME-24 | P0 | Implement bundle manifest and safe export | ME-22, ME-23 | 3 | Full/minimal bundles validated, privacy defaults applied. |
| ME-25 | P0 | Implement offline bundle verification and replay | ME-24 | 4 | Zero network, tamper tests and semantic replay. |
| ME-26 | P0 | Implement CLI inspect/verify and report formats | ME-22, ME-25 | 3 | Structured output, flags and documented exit codes. |
| ME-27 | P0 | Security hardening and fuzz regressions | ME-26 | 3 | High-risk fixtures and no known silent verification failures. |
| ME-28 | P0 | Publish v0.1 documentation and fixture corpus | ME-27 | 2 | Clean-room installation and replay documented. |
| ME-29 | P1 | Import selected module inventory | ME-26 | 2 | Streaming JSON input and exact version identity. |
| ME-30 | P1 | Handle replacements/workspace/vendor scope | ME-29 | 3 | Explicit incomplete status and path redaction. |
| ME-31 | P1 | Implement deps.dev version adapter | ME-09, ME-22 | 2 | Raw and normalised claims retained; failures isolated. |
| ME-32 | P1 | Implement scope-aware comparison engine | ME-31, ME-21 | 3 | Agreement, scope differences and disagreement fixtures. |
| ME-33 | P1 | Record version retraction/deprecation observations | ME-31 | 2 | Controlling version and observation date captured. |
| ME-34 | P1 | Implement evidence diff | ME-32 | 2 | Old/new versions and semantic/time differences separated. |
| ME-35 | P1 | Implement policy and baseline exceptions | ME-34 | 3 | Deterministic policy tests including expiry. |
| ME-36 | P1 | Implement exact-identity BOM sidecar / one exporter | ME-32 | 4 | Official schema validation and round-trip test. |
| ME-37 | P1 | Implement batch manifest collection and resumption | ME-23, ME-26 | 3 | Bounded workers, explicit failures and restart. |
| ME-38 | P1 | Build reviewed public corpus and rights manifest | ME-37 | 4 | Version manifest, sampling and rights audit. |
| ME-39 | P1 | Implement deterministic NDJSON export and validation | ME-38 | 3 | Rebuildable frozen snapshot, published data dictionary. |
| ME-40 | P1 | Implement cache status and safe GC | ME-23 | 2 | Dry-run, pinned bundle and race tests. |
| ME-41 | P1 | Publish CI recipes and secure example | ME-35 | 2 | Safe sample workflow and report artifacts. |
| ME-42 | P1 | Package library API and upstream integration sample | ME-36 | 3 | Independent consumer runs offline against fixtures. |
| ME-43 | P1 | Execute pilot and benchmark study | ME-39, ME-41, ME-42 | 5 | Document participant results, limitations and measured resources. |
| ME-44 | P1 | Review release security, compatibility and data rights | ME-43 | 3 | Release checklist and fix/triage critical issues. |
| ME-45 | P1 | Release stable candidate and governance docs | ME-44 | 2 | Reproducible release instructions and maintainership plan. |
| ME-46 | P2 | Investigate portable checksum-log proofs | ME-16, ME-25 | 5+ | Independent verification proof-of-concept or documented infeasibility. |
| ME-47 | P2 | Binary metadata import and scope | ME-29 | 3+ | Untrusted metadata semantics and fixtures. |
| ME-48 | P2 | VCS/archive origin linkage | ME-32 | 5+ | Immutable revision linkage with explicit limitations. |
| ME-49 | P2 | Advisory adapter/OSV metadata | ME-31 | 3+ | Version/time scoped advisory claims; no reachability claims. |

The P0/P1 plan represents roughly 100–120 focused engineering days including discovery and release work. A 12–16 week calendar is ambitious for a full-time experienced engineer and unsuitable for part-time work without narrowing scope. A part-time schedule may require 6–9 months. P2 tasks are excluded from the initial grant-sized scope. Pilot recruitment and upstream reviews run in parallel but cannot be guaranteed.

## 22. Milestones and final deliverables

### 22.1 Milestone roadmap

| Milestone | Indicative duration (focused weeks) | Required outputs | Exit gate |
|---|---|---|---|
| M0 — Validate gap | 1–2 | Reproductions, competitive matrix, interview notes and scope decision | A concrete evidence gap remains or upstream collaboration is agreed. |
| M1 — Exact artifact acquisition | 2–3 | Identity library, proxy/local acquisition, bounded archive validation and hashing | Go-compatible hashes demonstrated; privacy and resource limits tested. |
| M2 — Integrity and licence claims | 3–4 | Authenticated checksum lookup, scoped detection, typed claims and schema | No false verification on negative fixtures; uncertainty explicit. |
| M3 — Portable evidence MVP | 2–3 | Store, bundle export, offline replay, CLI, fixture corpus | P0 acceptance gates met and clean-room demonstration works. |
| M4 — Workflow integrations | 3–4 | Inventory import, comparisons, diff, policy, one BOM integration | Scope-safe comparisons and valid standard exports. |
| M5 — Data and external validation | 3–4 | Public dataset, independent pilot, library integration sample and release docs | Measured evidence quality, rights review, security review and maintained release candidate. |

Use a bounded first funding scope (M0–M3 or selected M4 tasks) if available time or budget cannot support all milestones. Milestones are sequential capability gates, not promises of calendar dates or third-party acceptance. Choose deliverables independently in any actual application.

### 22.2 Final deliverable catalogue

| ID | Deliverable | Acceptance evidence | Release |
|---|---|---|---|
| D01 | Research and gap report | Reproducible comparisons, documented unresolved gap, upstream option. | Discovery |
| D02 | Project governance and licence | Public repository, rights-reviewed licence, maintainer and contribution policy. | P0 |
| D03 | Go CLI | Installable versioned binary; inspect and verify documented. | P0 |
| D04 | Identity and version engine | Official validation/escaping test suite. | P0 |
| D05 | Module proxy and local reader | Mock endpoint and offline import tests. | P0 |
| D06 | Safe archive analyser | Negative ZIP/security fixtures; enforced budgets. | P0 |
| D07 | Go hash verification library | ZIP/mod h1 matches reference; raw digest distinguished. | P0 |
| D08 | Authenticated checksum-log integration | Positive/negative log fixtures and policy documentation. | P0 |
| D09 | Local baseline comparison | Separate pin checks and explicit conflict handling. | P0 |
| D10 | Licence/notice evidence collector | Version-pinned detector and scope-labelled observations. | P0 |
| D11 | Versioned evidence schema | Public schema, data dictionary, valid and invalid examples. | P0 |
| D12 | Semantic claim identity mechanism | Determinism and canonicalisation tests. | P0 |
| D13 | Local content-addressed cache | Atomic persistence, tamper and concurrency tests. | P0 |
| D14 | Portable evidence bundle | Minimal/full profiles and explicit limitations. | P0 |
| D15 | Offline verifier and replay | Network-denied clean-room replay and tamper detection. | P0 |
| D16 | Human/machine reports | Terminal and JSON output; typed failure and exit codes. | P0 |
| D17 | Synthetic regression corpus | At least 35 rights-cleared fixtures and coverage map. | P0 |
| D18 | Security and privacy documentation | Threat model, egress policy, supported versions, reporting process. | P0 |
| D19 | Selected dependency inventory adapter | Selected graph, replacements and workspace limitations tested. | P1 |
| D20 | External metadata adapter | Version-specific claims with source response provenance. | P1 |
| D21 | Claim reconciliation and evidence diff | Scope-aware differences and unknowns; regression tests. | P1 |
| D22 | Policy and baseline evaluator | Named rules, exceptions and CI exit semantics. | P1 |
| D23 | BOM interoperability adapter | One validated standard export or sidecar plus mapping documentation. | P1 |
| D24 | Public reference dataset and schema | Bounded versioned corpus, NDJSON, data rights and reproducible transformation. | P1 |
| D25 | Batch processing and cache management | Resumption, quota, dry-run GC and bounded concurrency. | P1 |
| D26 | CI integration examples | Least-privilege recipe, independent usage example. | P1 |
| D27 | Reusable Go library and integration sample | Consumer example; documented API and upstream contact outcome. | P1 |
| D28 | Evaluation and benchmark report | Measured coverage, reproducibility, disagreement rates and performance. | P1 |
| D29 | User and contributor documentation | Quickstart, trust model, limitations, troubleshooting and data guide. | P1 |
| D30 | Stable release candidate | Published tagged release, checksums, support policy and acceptance report. | P1 |

Every deliverable must be publicly inspectable where rights and security permit. Completion means working software or documentation with acceptance evidence, not merely a repository, an issue marked closed or a conceptual feature list. No promised merge, external certification, user count or funding decision is within unilateral project control.

### 22.3 Scope control and budget reasoning (research only)

An initial grant-sized project should prioritise D01–D18 and possibly D20/D24 if a metadata consumer needs them. Compare the expected work against existing components and independently estimate realistic labour rates, overhead, testing resources, external review and contingency. Any real grant scope, amounts, deliverables and payment milestones must be human-authored, negotiated and consistent with the applicable fund's terms. Do not reuse this AI-generated document as a grant proposal or present a proposed budget as an award.

## 23. Release strategy, documentation and definition of done

### 23.1 Release levels

| Release | Meaning | Required gates |
|---|---|---|
| v0.0.x research prototype | Experiments only; no production assurance claim | Scope explicitly experimental, fixture tests. |
| v0.1 MVP | Exact public module inspection and L0–L2 evidence replay | All applicable P0 tests; installation and documented limitations. |
| v0.2 pilot | Selected graph, comparison and BOM integration | P1 workflow tests, at least one external feedback round sought. |
| v0.3 / v1.0 candidate | Public dataset, stable evidence schema and maintained library | P1 gates, security/data rights review, compatibility policy. |
| v1.0 | Stable contract when maintainers judge readiness | Published support window, migration guidance and schema guarantees. |

Use signed/versioned releases and SHA-256 checksums where feasible. Publish SBOM and release provenance for ModuleEvidence itself using existing trusted tools. Pin versions in installation examples (`go install ...@vX.Y.Z` only after a real module path/version exists). Publish build instructions and support Linux/macOS/Windows as tested. Distinguish reproducible source build instructions from experimentally verified bit-for-bit reproducible binaries. Do not promise binary reproducibility without testing.

### 23.2 Required documentation

- README: problem, differentiation, installation, exact version inspection, screenshot or text report, license and limitations.
- Quickstart: collect an actual public module version and replay a permitted sample bundle offline.
- CLI reference: inputs, defaults, private patterns, environment behaviour, exit codes and examples.
- Evidence format: schema version, identity, claims, observations, references, canonicalisation and extension points.
- Trust model: local pin vs sumdb, L0–L3 levels, trust roots, origin claims and non-guarantees.
- Licence evidence guide: ambiguous, missing, declared and detected examples; no legal advice.
- Integration: selected graph input, BOM mapping, CI recipe and privacy.
- Dataset: sampling, licence/rights, source attribution, data dictionary and correction procedure.
- Developer guide: architecture, package boundaries, local fixtures, tests and fuzzing.
- Operations: cache, offline mode, network limits, troubleshooting and security disclosure.

### 23.3 MVP release checklist

- [ ] Competitive evaluation completed and standalone/upstream decision documented.
- [ ] Working name and repository namespace checked, licence/third-party dependencies reviewed.
- [ ] Exact-version input and local/proxy acquisition work without executing module code.
- [ ] ZIP/mod integrity results match Go fixtures and failures are explicit.
- [ ] Authenticated checksum lookup and local pins remain distinct.
- [ ] Licence and notice observations retain source, file path, hash and scope.
- [ ] Unknown evidence and missing artifacts are never marked verified.
- [ ] JSON schema, canonical claim identity and sample bundle are published.
- [ ] Full replay works with network disabled; minimal bundle limitations documented.
- [ ] Malicious ZIP, private-path leakage and tampering tests pass.
- [ ] CLI exit codes, output, versioned install instructions and examples tested.
- [ ] Security policy, known limitations and release checksums published.

### 23.4 Stable release checklist

- [ ] Selected inventory imports preserve effective version and replacement semantics.
- [ ] External metadata comparison does not collapse scopes or overwrite disagreements.
- [ ] Diff and policy integration work in a secure example CI pipeline.
- [ ] One existing BOM format/sidecar mapping passes schema and round-trip tests.
- [ ] Public dataset includes sampling, attribution, rights, version and completeness manifest.
- [ ] Evaluation reports measured outcomes and denominators, not marketing claims.
- [ ] At least one independently reproducible integration sample and external feedback outcome documented.
- [ ] Core negative-path tests, race tests, security review and compatibility matrix complete.
- [ ] Stable schema support and maintainer release responsibilities defined.

## 24. Funding context and compliance

### 24.1 NLnet CodeSupply

The official CodeSupply call focuses on better quality and access to software metadata and infrastructure supporting open reference datasets [R14, R15]. ModuleEvidence's strongest potential contribution is the portable evidence specification, rights-reviewed version-specific reference data, and integration with an existing metadata system. A generic commercial scanner would be a weaker fit. No award or project-specific approval has been received.

As of 24 December 2026, the official NLnet application page displays **3 January 2027 at 12:00 CET (4:30 PM IST)** as the next deadline [R16]. Verify the relevant call and funding availability before applying. CodeSupply requires a strong European dimension; its eligibility page describes the funding share for contributors in eligible countries. India appears on NLnet's published Horizon Europe-eligible list [R17]; this supports geographic eligibility, not guaranteed approval. Confirm any individual contractual, tax, payment or residence details with the programme.

**Generative AI policy — essential:** NLnet policy v2.0, effective October 20, 2026, prohibits GenAI use in writing proposals and interactive evaluation answers, with limited accessibility exceptions described by NLnet; funded work permits read-only analytical assistance rather than generated implementations [R18–R19]. Significant pre-existing AI-generated code or expected code additions from elsewhere must be disclosed. The FAQ also addresses pre-existing generated specification text. This document is clearly AI-generated planning material. Do not copy it into an application, submit it as a human-authored grant deliverable or instruct an AI coding agent to implement funded work. Independently research the problem, derive your own design and milestones, write your own proposal and seek clarification from NLnet if earlier generated design material is part of the project. Conventional deterministic automation, testing and reproducible generation are not the same as generative AI.

Questions to resolve independently before an application:

1. Which existing CodeSupply partner or metadata consumer actually needs this evidence format?
2. What missing capability can be demonstrated with reproducible examples, and why is it not better solved by an upstream patch?
3. Which outputs can be published under compatible open licences and how will source rights be preserved?
4. Can the selected scope be completed and maintained independently with the available time and skills?
5. How will human-authored development and prior AI-generated material be handled transparently under the applicable policy?
6. What exact scope, payment milestones and obligations will the programme accept?

### 24.2 FLOSS/fund sustainability pathway

FLOSS/fund's current FAQ prioritises existing, widely used, impactful projects and excludes very new or minimally used projects [R20]. It asks for a published `funding.json` manifest. A new ModuleEvidence repository is not an immediate FLOSS/fund funding strategy. First establish useful independent adoption, stable releases, real maintainer burden, downstream integrations and governance. Any future sustainability application should finance distinct work (e.g., maintenance, compatibility and security improvements), not duplicate another fund's paid deliverables. No personal entitlement to grant proceeds should be assumed.

### 24.3 Funding-related records to maintain

Maintain public release notes, issue backlog, completed deliverables and evidence of external use. Track which tasks are supported by which funding source, actual time and costs, and obligations in a private or suitably redacted ledger. Record written maintainer or funding approvals. Never misrepresent pilot interest, stars, reported bugs, integrations or research results. Actual grant agreements supersede this planning material.

## 25. Adoption, community and sustainability plan

### 25.1 Validation before feature expansion

The strongest distribution path is adoption by an existing workflow, not a flashy dashboard. Start with maintainers who already produce Go SBOMs, manage dependency data or perform licence reviews. Offer a minimal reproducible example of exact-version evidence and offline replay. Ask how they currently investigate discrepancies, how much time it costs, whether existing tools suffice, what evidence is missing, and what output format they can consume. Record consent before quoting named feedback.

| Validation action | Suggested target | Decision criterion |
|---|---:|---|
| Reproduce real reported problems | 3 | Reproductions still relevant; upstream fixes acknowledged. |
| Compare competing tools | 3–5 | A specific missing capability survives fair comparison. |
| Interview independent practitioners | 5–10 | Repeated problem in actual workflows, not just generic interest. |
| Contact relevant upstream teams | 2–3 | Integration route or actionable technical feedback identified. |
| Recruit independent pilot users | 3 | People willing to try a working release, not merely star it. |
| Measure one reviewer task | 1 controlled study | Evidence of time or quality benefit with limitations reported. |

These are goals, not findings. If practitioners are satisfied with available tools or an upstream team already implements the feature, narrow scope, contribute upstream, or stop standalone development. Do not artificially manufacture user demand.

### 25.2 Adoption channels and assets

| Channel | What to share | How to assess adoption |
|---|---|---|
| Go community | Reproducible exact-version evidence tutorial | Independent issue reports and examples. |
| SBOM / SPDX / CycloneDX communities | Evidence schema mapping and concrete discrepancy case | Downstream parser and integration feedback. |
| CodeSupply / AboutCode / Ecosyste.ms | Small rights-reviewed data sample and schema | Actual ingestion or documented feedback. |
| OpenSSF / supply-chain practitioners | Trust model and verification limitations | Technical review, security issues and reproducible tests. |
| Go release engineering teams | CI diff recipe and offline verification | Repeat workflow use and independent reports. |
| Documentation and technical blogs | Historical licence review walkthrough | Useful questions, external links and reproducible examples. |

These are potential audiences, not confirmed collaborators. Avoid unsolicited bulk outreach and promotional claims. The initial public README should show a clear, short workflow and link to the trust model rather than promising complete compliance.

### 25.3 Suggested adoption and impact metrics

| Metric | Early pilot | Longer-term aspiration |
|---|---:|---:|
| Independent users willing to try | 3 | 10+ active external users |
| Independently demonstrated recurring workflows | 1 | 5+ teams or projects |
| External technical contributions | 1 useful review/PR | 5–10 contributors |
| Existing tool/data integrations | 1 documented proof-of-concept | 2–3 maintained integrations |
| Public module versions in dataset | 30–50 reviewed | 200–500+ rights-reviewed snapshot |
| Release cadence | MVP and pilot | Predictable maintenance releases |
| Reproducibility | Frozen fixture replay | Published reproducible reference data |

No stars, user counts or time savings are guaranteed. Track opt-in adoption, external integrations and independently linked usage; do not add telemetry merely to manufacture usage statistics. Prioritise maintenance quality and meaningful production use over popularity. FLOSS/fund has no stated numerical thresholds corresponding to these aspirational metrics.

### 25.4 Governance and contributor experience

Start with a small maintainership model, public roadmap, issue templates, contributing guidelines and a clear decision process. Define acceptance standards for new source adapters, schema proposals and detector changes. Require reproducible fixtures for claims of verification bugs. Keep a public list of unsupported cases. Publish version support and security response expectations. Welcome contributions without artificially splitting tasks or assigning ownership without maintainer capacity. Retain upstream attribution. Establish backup maintainers if the project becomes depended upon.

## 26. Risk register, scope alternatives and immediate next steps

| Risk | Likelihood / impact (assessment) | Mitigation and decision trigger |
|---|---|---|
| Existing tools already cover evidence use case | High / High | Run competitive proof before building; contribute upstream if gap is absent. |
| CodeSupply consortium has overlapping roadmap | Medium / High | Ask for technical feedback; align with existing data infrastructure. |
| Incorrect Go hash or sumdb semantics | Medium / Critical | Official x/mod primitives and reference fixtures; independent security review. |
| False licence conclusions | High / High | File-scoped observations, no automatic legal conclusions, reviewed corpus. |
| Private module leakage | Medium / Critical | Public-only default, hard offline mode, egress policy and tests. |
| Public data redistribution violates upstream rights | Medium / High | Metadata-only defaults, rights audit and removal/correction process. |
| External API quotas or changed schema | High / Medium | Bounded requests, pinned fixtures and independent primary evidence. |
| Unsupported offline trust assertions | Medium / High | L0–L3 model; defer L3 until independently verified proof design. |
| Scope exceeds one developer's availability | High / High | Narrow M0–M3, drop optional adapters/dashboard, re-estimate after pilot. |
| Adoption below expectations | High / High | Interview/pilot gate, integrate existing workflows, stop if no real need. |
| Grant not selected | High uncertainty / Medium | Keep project independently useful; no assumption of award; avoid grant-driven scope creep. |
| Name/namespace conflict | Unknown / Medium | Search GitHub, pkg.go.dev and relevant trademarks before public release. |
| GenAI policy incompatible with workflow | Medium / High | Independently write design, proposal, implementation; disclose prior material and seek clarification. |
| Supply-chain compromise of ModuleEvidence itself | Medium / High | Pinned dependencies, review, signed releases, security reporting. |

### 26.1 Scope alternatives

- **A — Small CLI:** exact version, artifact integrity, scoped licence evidence and offline replay. Best first demonstration; skip metadata API and dataset until validated.
- **B — Dataset and library:** prioritise evidence schema, frozen fixture corpus and exporter for an existing CodeSupply data pipeline. Strong if a downstream consumer confirms interest; may not need a standalone CLI beyond a demo.
- **C — Upstream integration:** extend an existing Go SBOM/licence tool to export reproducible provenance and evidence. Often the most efficient option when users and maintainers are already present.
- **D — Larger independent project:** full P0/P1 workflow, but only after competitive evidence and maintenance capacity support the scope.

### 26.2 First seven independently performed validation steps

1. Read the official Go module reference and CodeSupply programme/AI policy pages directly. Confirm name availability and any grant eligibility uncertainty.
2. Select a small set of public version-pinned examples, including a nested module and a licence-history example, plus ordinary controls. Verify that redistribution of any fixtures is permitted.
3. Manually compare `go mod download -json`/Go hash records, exact module ZIP contents, go-licenses output, cyclonedx-gomod evidence and deps.dev version results. Run only trusted tools in a safe isolated environment; record versions and network activity.
4. Identify a specific evidence gap that remains, not a hypothetical disagreement caused by comparing different scopes. Document actual outcomes even if they disprove the project idea.
5. Discuss the gap with relevant users and upstream maintainers. Choose independent library vs upstream extension based on feedback and real maintenance costs.
6. Independently decide the smallest useful scope, acceptance tests and implementation plan. Implement a human-authored prototype for one explicit version and independently reproduce its evidence offline, consistent with applicable fund rules.
7. If the problem remains meaningful, prepare your own project and funding materials in your own words. If not, pivot to an upstream contribution rather than pursue a duplicate project for the sake of funding.

## 27. References and source register

Primary technical sources and examples consulted on 24 December 2026 unless noted otherwise. The links are intended for independent verification and may evolve. Historical GitHub issues demonstrate reported problems, not necessarily present-day unfixed bugs. Proposed requirements, budgets, targets, schema, CLI and milestones in this document are design hypotheses, not sourced facts or implemented results.

[R1]: https://go.dev/ref/mod
[R2]: https://index.golang.org/
[R3]: https://pkg.go.dev/golang.org/x/mod/module
[R4]: https://pkg.go.dev/golang.org/x/mod/zip
[R5]: https://pkg.go.dev/golang.org/x/mod/sumdb/dirhash
[R6]: https://pkg.go.dev/golang.org/x/mod/sumdb
[R7]: https://pkg.go.dev/license-policy
[R8]: https://docs.deps.dev/api/v3/
[R9]: https://docs.deps.dev/faq/
[R10]: https://github.com/google/go-licenses/issues/186
[R11]: https://github.com/CycloneDX/cyclonedx-gomod
[R12]: https://github.com/uw-labs/lichen
[R13]: https://github.com/mitchellh/golicense
[R14]: https://nlnet.nl/codesupply/
[R15]: https://nlnet.nl/codesupply/eligibility/
[R16]: https://nlnet.nl/propose/
[R17]: https://nlnet.nl/NGI0/european-dimension/
[R18]: https://nlnet.nl/foundation/policies/generativeAI/2.0/
[R19]: https://nlnet.nl/foundation/policies/generativeAI/faq/
[R20]: https://floss.fund/faq/
[R21]: https://github.com/google/go-licenses
[R22]: https://github.com/google/deps.dev
[R23]: https://pkg.go.dev/golang.org/x/mod/sumdb/note
[R24]: https://go.dev/doc/security/vuln/
[R25]: https://go.dev/doc/security/vuln/database
[R26]: https://spdx.github.io/spdx-spec/v2.3.1/package-information/
[R27]: https://spdx.github.io/spdx-spec/v2.3/file-information/
[R28]: https://cyclonedx.org/docs/1.6/json/
[R29]: https://github.com/package-url/purl-spec
[R30]: https://github.com/anchore/syft
[R31]: https://aboutcode.org/
[R32]: https://ecosyste.ms/
[R33]: https://www.softwareheritage.org/
[R34]: https://www.rfc-editor.org/rfc/rfc8785
[R35]: https://fundingjson.org/
[R36]: https://nlnet.nl/news/2026/20261020-AI-policy.html

| Ref | Source | Relevance |
|---|---|---|
| R1 | [Go Modules Reference][R1] | Normative module, version, proxy, ZIP, retraction and checksum semantics. |
| R2 | [Go module services][R2] | Public mirror, index and checksum database. |
| R3 | [x/mod/module][R3] | Official validation and path/version escaping primitives. |
| R4 | [x/mod/zip][R4] | ZIP structure and safety constraints; CheckZip limitations. |
| R5 | [x/mod/sumdb/dirhash][R5] | Exact Go content-hash semantics. |
| R6 | [x/mod/sumdb][R6] | Checksum client and authenticated lookup integration. |
| R7 | [Go Packages licence policy][R7] | Existing licence detection and recognised file naming. |
| R8 | [deps.dev API v3][R8] | Versioned metadata integration contract. |
| R9 | [deps.dev FAQ][R9] | Licence inference and graph limitations. |
| R10 | [go-licenses issue #186][R10] | Reported nested module licence issue; reproduce before making claims. |
| R11 | [cyclonedx-gomod][R11] | Existing Go SBOM and licence evidence functionality. |
| R12 | [lichen][R12] | Existing compiled Go binary licence analysis. |
| R13 | [golicense][R13] | Historical default-branch licence limitation. |
| R14 | [NLnet CodeSupply][R14] | Funding focus on open software metadata infrastructure. |
| R15 | [CodeSupply eligibility][R15] | Eligible activities and geographic requirements. |
| R16 | [NLnet application page][R16] | Current call deadline and application instructions. |
| R17 | [European dimension][R17] | Published eligible country list including India. |
| R18 | [NLnet GenAI policy v2.0][R18] | Proposal and development restrictions. |
| R19 | [NLnet GenAI FAQ][R19] | Clarifications about prior generated material and read-only use. |
| R20 | [FLOSS/fund FAQ][R20] | Mature project focus and funding manifest. |
| R21 | [go-licenses][R21] | Existing licence inventory and collection tool. |
| R22 | [deps.dev API source][R22] | API definitions and integration examples. |
| R23 | [sumdb/note][R23] | Established signed-note verification primitives. |
| R24 | [Go vulnerability management][R24] | Existing vulnerability and reachability analysis. |
| R25 | [Go vulnerability database][R25] | Optional advisory data integration contract. |
| R26–27 | [SPDX package][R26] / [file information][R27] | Declared vs concluded vs detected licence semantics. |
| R28 | [CycloneDX JSON 1.6][R28] | BOM schema and evidence export design. |
| R29 | [Package URL specification][R29] | Cross-tool package identity; consult Go type definition. |
| R30 | [Syft][R30] | Existing SBOM generation; candidate interop, not replacement. |
| R31 | [AboutCode][R31] | Existing open software metadata and licence tooling. |
| R32 | [Ecosyste.ms][R32] | Existing open ecosystem metadata infrastructure. |
| R33 | [Software Heritage][R33] | Candidate archival source linkage. |
| R34 | [RFC 8785][R34] | Candidate canonical JSON standard; evaluate before choosing. |
| R35 | [Funding JSON][R35] | Sustainability funding manifest specification. |
| R36 | [NLnet policy announcement][R36] | Effective policy change and context. |

### Final design decision

The minimum defensible project is not a new licence scanner or another package database. It is a reusable and independently inspectable evidence layer for exact Go module versions, with authenticated integrity checks where available, scope-aware licence observations and explicit limits on what offline replay can establish. Validate the unmet need with existing projects before committing to a new repository. A small, well-tested upstream contribution may be more useful and fundable than a large redundant product.
