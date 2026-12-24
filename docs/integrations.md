# Integrations

## Go projects

The tool reads the output of `go list -m -json all`. It doesn't run `go`, because a repository can influence what `go` does.

```sh
go list -m -json all | moduleevidence inventory --input - --go-sum go.sum --out inventory.json
moduleevidence collect --inventory inventory.json --out project.bundle
```

Use this list and not `go.sum`. `go.sum` also has entries for versions that lost the version selection.

| In your project | In the inventory |
|---|---|
| `replace a => b v1.2.3` | Both are recorded. Evidence is collected for `b v1.2.3`, the module you really use. |
| `replace a => ./local` | Listed as local. Not collected, and the path is left out. The exit code is 5. |
| `vendor` folder | Use `go list -m -mod=mod -json all` for the list and `--scope vendor`. Evidence is about the published modules, not the vendored copies. |
| `go.work` | Recorded as a workspace. The selection can differ from that of each module on its own. |
| Private module | Not looked up anywhere. The exit code is 5. |

## SBOMs

`enrich` matches SBOM components with evidence and writes a sidecar with everything. For CycloneDX 1.6 JSON it can also add the parts that fit to the SBOM itself.

A component matches if its package URL has the same path and version. If only the letter case differs, the component name has to have the right case. Anything else is listed as not matched, with the reason.

### CycloneDX mapping

| Evidence | Goes to | Note |
|---|---|---|
| Detected licences | `component.evidence.licenses` | Only for texts that were clearly recognised. File paths are lost, so look in the sidecar. |
| SHA-256 of the zip | Property `moduleevidence:zip-sha256` | Not in `hashes`, because the component could also mean the unpacked source |
| Go `h1` hashes | Properties `moduleevidence:go-zip-h1` and `moduleevidence:go-mod-h1` | They are not hashes of a file |
| Log and licence state | Properties `moduleevidence:zip-vs-sumdb`, `moduleevidence:mod-vs-sumdb`, `moduleevidence:license-evidence`, `moduleevidence:completion` | |
| Report | Properties `moduleevidence:report-digest` and `moduleevidence:semantic-digest` | Find the report in the bundle by its digest |
| Licence conclusion | Property `moduleevidence:license-conclusion` with the value `NOASSERTION` | `licenses` is never changed |
| Claims, scopes, comparisons, conflicts | Sidecar only | Linked as an external reference with its SHA-256 |

Everything else in the file stays as it was. The input and the output are both checked against the official schema. If the SBOM already has licences that differ from what was detected, the SBOM keeps its value and the sidecar lists the conflict.

A signed SBOM isn't touched, because a change would break the signature. Use `--sidecar-only`.

### SPDX

SPDX 2.x JSON files are read for matching and get a sidecar. `licenseConcluded` is a decision by a person, so nothing is written there.

## CI

[examples/dependency-review](../examples/dependency-review/README.md) has a GitHub workflow for pull requests. It uses no secrets, has read-only permissions, runs on `pull_request` and reads the policy from the base branch, so a pull request can't loosen its own rules.

For other systems, the steps are:

```sh
go list -m -json all | moduleevidence inventory --input - --out inventory.json
moduleevidence collect --inventory inventory.json --out after.bundle
moduleevidence diff before.bundle after.bundle
moduleevidence policy check after.bundle --baseline before.bundle
```

A few hints:

- Pin the version of the tool.
- Keep the cache directory between runs. Files in it are checked again when they are read.
- Look at the exit code of `collect`. 5 means that something is missing, often because a server was slow. `--resume` picks up where it stopped.
- Bundles name your dependencies. Think about who can read the build artifacts.
