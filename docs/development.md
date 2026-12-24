# Development

You need Go 1.26 or later. Nothing else is required to build and test.

```sh
go build ./...
go test ./...
./scripts/check.sh
```

`check.sh` runs the formatter, `go mod tidy`, `go vet` for four platforms, `staticcheck` and `govulncheck`. It downloads the last two at a fixed version. The tests make no network requests.

## Layout

| Path | Job |
|---|---|
| `cmd/moduleevidence` | `main` and signals |
| `internal/cli` | Flags, output, exit codes. No decisions about evidence. |
| `inspector` | Public API. Fetches files and puts reports together. |
| `internal/analyze` | Turns files into claims. A pure function used by both inspection and replay. |
| `evidence`, `schema` | Data types, claim IDs, JSON Schemas |
| `internal/identity` | Module paths, versions, escaping, package URLs |
| `internal/egress`, `internal/fetch` | Which hosts may be reached, and HTTP with limits |
| `internal/archive` | Reads zips without unpacking them, computes hashes |
| `internal/integrity/gosum`, `internal/integrity/sumdb` | `go.sum` pins, checksum log client and proofs |
| `internal/license`, `internal/spdx` | Candidate files, detector, SPDX expressions |
| `internal/claims` | Makes claims and compares them |
| `internal/acquire/depsdev`, `internal/lifecycle` | deps.dev answers, retraction and deprecation |
| `internal/store`, `internal/bundle` | Cache and bundles |
| `internal/diff`, `internal/policy`, `internal/export`, `internal/inventory`, `internal/dataset` | One command each |
| `internal/report` | Text output and escaping |
| `internal/testkit` | Fixtures, a local proxy and a checksum log with test keys |

The [architecture page](architecture/README.md) explains how data flows through these.

### Rules worth keeping

- `internal/analyze` has no access to the network, the clock or the cache. This is what makes replay possible.
- Every request goes through `internal/egress`. Don't create an `http.Client` anywhere else.
- Nothing from a module is ever run, and zips are never unpacked to disk.
- Text from a module is escaped before it reaches a terminal (`report.Safe`).
- `unknown` is an allowed answer. Don't turn a missing value into a good one.

## Fixtures

Each file in [testdata/modules](../testdata/modules) describes one module and what the tool should say about it. `internal/testkit` builds the zip and serves it from a local proxy, with a checksum log that is signed by a key made for tests.

Add a case by copying a file. `covers` names the acceptance cases it belongs to. See [testdata/README.md](../testdata/README.md).

The bundles in `testdata/bundles` are made from fixtures. If you change the format on purpose, write them again and look at the diff:

```sh
MODULEEVIDENCE_UPDATE_SAMPLES=1 go test ./inspector -run TestUpdateSamples
```

## Other checks

| Command | What it does |
|---|---|
| `go test -race ./...` | Race detector |
| `./scripts/coverage.sh` | Fails if a core package drops under 80 % statement coverage |
| `./scripts/fuzz.sh 30s` | Runs every fuzz target for that long. Go saves a crashing input under `testdata/fuzz`; commit it. |
| `go test ./inspector -run '^$' -bench . -benchmem` | Benchmarks |
| `MODULEEVIDENCE_LIVE=1 go test ./inspector -run Live -v` | Uses the real public services. Runs weekly in CI. |

Tests named after a case, such as `TestT19Limits`, belong to the acceptance list in [traceability](traceability.md). A test checks that every case has at least one.

## Changing what the tool reports

A change to the detector, to the rules for candidate files or to the header scan changes claims. Raise the matching version (`CandidateRulesVersion`, `HeaderVersion`), so that old bundles are reported as unsupported and not as wrong. Then build the reviewed corpus again and list what changed in the pull request:

```sh
go run ./internal/tools/evaluate -labels corpus/labels/reviewed-v0.1.0.json dataset/v0.1.0/reviewed
```

## Moving the module

`./scripts/rename-module.sh new/module/path` changes the module path everywhere. The schema IDs don't contain it.
