# Test data

Nothing here was copied from a real module. All module names, contents and hashes are made up, and the checksum log is signed with a key that exists only for tests.

| Directory | Content |
|---|---|
| `modules` | 53 module descriptions with the expected result |
| `bundles` | Sample evidence bundles made from such modules, one of them damaged on purpose |
| `sbom` | A made-up CycloneDX file and the result of `enrich` |

## Module descriptions

```yaml
about: "What this case is for."
covers: ["T21"]
module: "example.test/repo/nested"
version: "v1.0.0"
files:
  - {name: "go.mod", text: "module example.test/repo/nested\n\ngo 1.22\n"}
  - {name: "LICENSE", license: "Apache-2.0"}
expect:
  completion: "complete"
  detected: {LICENSE: ["Apache-2.0"]}
```

`covers` names the [acceptance cases](../docs/traceability.md). `license` inserts a standard text. Other fields change what the local proxy or the checksum log answers, or damage the zip.

## Rights

The licence texts used by the fixtures are in [internal/testkit/texts](../internal/testkit/texts). They come from the SPDX License List and belong to their stewards. They are test input here. They are not the licence of this project or of the fixtures, except that the project uses Apache-2.0 too.

Everything else is under the Apache License 2.0, like the rest of the repository.
