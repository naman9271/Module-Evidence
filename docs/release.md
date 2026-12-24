# Releases

## What is supported

| | |
|---|---|
| Tool | The latest release gets fixes. Before 1.0 there are no backports. |
| Go | The two latest major releases, now 1.26 and 1.27 |
| Systems | Linux, macOS and Windows. CI tests them on the default GitHub runners. Release files are built for Linux and macOS on amd64 and arm64, and for Windows on amd64. |
| Evidence format | Before 1.0, a minor version of the schema may break. Readers refuse what they don't know. |
| Go packages | Before 1.0, a minor version may change exported names. The changelog says so. |

Windows differs in one point: file permissions of the cache are those of your user directory.

## Making a release

1. Set the version in `internal/version/version.go` and update `CHANGELOG.md`.
2. Run the checks:

   ```sh
   go test ./...
   go test -race ./...
   ./scripts/check.sh
   ./scripts/coverage.sh
   ./scripts/fuzz.sh 5m
   MODULEEVIDENCE_LIVE=1 go test ./inspector -run Live -v
   ```

3. Go through the lists below and update them.
4. Tag the commit with `vX.Y.Z` and push the tag. The workflow runs the tests, builds the files, attests them and creates a draft release. It needs a GitHub environment named `release`; set a required reviewer for it.
5. Download the draft files, check them, try the quickstart with the binary, then publish.

`./scripts/release.sh vX.Y.Z` makes the same files on your machine, in `dist`. It needs GNU tar. Run it in a clean checkout, because the Go version control stamp says whether files were changed.

## Checking a release

```sh
sha256sum --check SHA256SUMS
gh attestation verify moduleevidence_v0.1.0_linux_amd64 --repo naman9271/Module-Evidence
```

The attestation shows which workflow run built the file. It says nothing about the quality of the dependencies.

## Before v0.1.0

- [x] Existing tools compared: [gap report](research/gap-report.md)
- [ ] Standalone or upstream decision made by the maintainer, after talking to users and upstream projects (draft: [ADR-001](architecture/adr/001-standalone-project.md))
- [ ] Name checked for conflicts with other projects and trademarks
- [x] Licences of the dependencies reviewed: [NOTICE](../NOTICE)
- [x] Exact versions from the mirror and from local files, without running module code
- [x] Hashes equal to those of the Go toolchain, failures explicit
- [x] Checksum log and `go.sum` kept apart
- [x] Licence and notice findings with source, path, hash and scope
- [x] Unknown or missing evidence is never shown as verified
- [x] JSON Schemas, claim IDs and sample bundles in the repository
- [x] Replay with the network off, limits of minimal bundles documented
- [x] Tests for malicious zips, private paths and tampering
- [x] Exit codes, output and examples tested
- [ ] Installation with `go install ...@v0.1.0` tested (needs the tag)
- [ ] CI green on all systems (needs a push; so far everything ran on Linux, and other systems were only compiled and vetted)
- [ ] Private vulnerability reporting switched on in the repository settings
- [ ] Release files and checksums published

## Before a stable release

- [x] Inventories keep versions and replacements apart
- [x] Comparisons keep scopes and disagreements
- [x] Diff and policy in an example workflow
- [ ] That workflow run in a real repository
- [x] CycloneDX output checked against the official schema, in both directions
- [x] Dataset with sampling, attribution, completeness and a rights file
- [ ] Rights of the dataset reviewed by a person who knows the subject
- [ ] Labels of the reviewed corpus confirmed by a person
- [x] Evaluation with measured numbers: [evaluation](research/evaluation-v0.1.0.md)
- [ ] Pilot with real users
- [x] Library example that runs without the command
- [ ] Feedback from outside the project written down
- [x] Negative tests, race detector and fuzzing
- [ ] Independent security review
- [ ] Support window for old schema versions decided
- [ ] Who makes releases, and who steps in, written into [MAINTAINERS.md](../MAINTAINERS.md)

## Dependencies

The program contains these modules. The licences are what the tool found in their root licence files. All of them allow use in an Apache-2.0 project as long as their notices are passed on, which the `licences` archive of a release does.

| Module | Licence files say |
|---|---|
| `github.com/google/licensecheck` | BSD-3-Clause |
| `github.com/package-url/packageurl-go` | MIT |
| `github.com/santhosh-tekuri/jsonschema/v6` | Apache-2.0 |
| `go.yaml.in/yaml/v3` | MIT and Apache-2.0, for different files |
| `golang.org/x/mod`, `golang.org/x/text` | BSD-3-Clause, with a patent grant |

The tests and the check script use more modules, which are not part of the release files.
