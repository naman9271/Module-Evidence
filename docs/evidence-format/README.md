# Evidence format

This describes schema version 0.1.0. The JSON Schemas are in [schema/v0.1](../../schema/v0.1), and `moduleevidence schema NAME` prints them. Valid and invalid examples are in [schema/examples](../../schema/examples).

| Document | Written by |
|---|---|
| `report` | `inspect` |
| `bundle-manifest` | `inspect --bundle`, `collect` |
| `bundle-verification` | `verify` |
| `inventory` | `inventory` |
| `diff` | `diff` |
| `policy-result` | `policy check` |
| `sidecar` | `enrich` |
| `corpus` | written by hand, read by `collect` and `dataset build` |
| `assertions` | written by hand, read by `inspect` |
| `dataset-manifest`, `dataset-record`, `dataset-claim`, `correction` | `dataset build` |

## Report

A report is about one module version.

| Part | What it holds |
|---|---|
| `module` | Ecosystem, path, version and package URL. The path is the identity, because package URLs lose upper case letters. |
| `selection` | How the version was chosen, if it came from an inventory. A `replace` keeps both the original and the effective module. |
| `run` | Tool and detector version, digest of the settings, limits, times and whether the run was `complete`, `incomplete` or `rejected` |
| `artifacts` | Files by SHA-256, with size and Go `h1`. The disposition says whether the file was stored, listed by digest only or rejected. |
| `acquisitions` | Where each file came from, when, and with which result. Failed attempts are here too. |
| `verifications` | One entry per check, with the expected and the actual value |
| `claims` | Statements, see below |
| `observations` | When each claim was seen |
| `comparisons` | Results of comparing claims |
| `assurance` | Summary by dimension, never a total |
| `license_conclusion` | Always `NOASSERTION` |
| `limitations`, `diagnostics` | What the report doesn't cover, and messages |
| `semantic_digest` | SHA-256 over the sorted claim IDs |

## Claims

A claim is one statement: subject, predicate, scope, value, source and evidence.

```json
{
  "id": "sha256:b5bcaa8e…",
  "subject": "cloud.google.com/go/compute/metadata@v0.5.0",
  "predicate": "integrity.mod_hash",
  "scope": {"kind": "module_manifest"},
  "value": {"go_h1": "h1:aHnloV2TPI38yx4s9+wAZhHykWvVCfu7hQbF+9CWoiY="},
  "source": {"kind": "module_proxy", "id": "golang.org/x/mod/sumdb/dirhash", "version": "h1"},
  "evidence": ["sha256:64f77874…"]
}
```

`evidence` lists the digests of the files behind the claim. Each one has to be described under `artifacts`.

| Predicate | Scope |
|---|---|
| `integrity.zip_hash` | `module_distribution` |
| `integrity.mod_hash`, `manifest.synthesized` | `module_manifest` |
| `file.present`, `license.detected` | `archive_file` |
| `license.declared` | `archive_file`, or `archive_file_set` for source files |
| `license.search` | `module_distribution` |
| `license.asserted` | As the source says: `module_version`, `archive_file`, `source_revision` or `repository_head` |
| `origin.claimed` | `module_version` |
| `lifecycle.retraction`, `lifecycle.deprecation` | `module_line`, with the version whose go.mod was read |

## Claim IDs

The ID is the SHA-256 of a JSON object with these members, written in canonical form:

| Member | Value |
|---|---|
| `projection` | `claim-v1` |
| `schema_major` | The number `0` |
| `module` | `ecosystem`, `path`, `version` |
| `predicate`, `scope`, `value`, `source` | As in the claim |
| `evidence` | Sorted, without duplicates |

Times, run IDs and local paths are not part of it. The same finding therefore has the same ID on every machine and every day. If a source changes its mind, the value changes and so does the ID.

The canonical form follows RFC 8785 with one restriction: numbers are integers between -(2^53-1) and 2^53-1. Members are sorted by UTF-16 code units, there is no white space, and strings use the shortest escapes. Lists that are sets, such as `spdx_candidates`, are sorted first. `matches` keeps its order.

To check an ID yourself, build the object, serialise it with any RFC 8785 library and hash the bytes.

## Bundle

A bundle is a tar file or a directory:

```text
manifest.json
README.txt
schema-version.txt
reports/<digest>.json
blobs/sha256/<digest>
```

`manifest.json` lists every report and every file by digest, and says whether the file is embedded. File names inside the bundle come from digests only. The digest of `manifest.json` identifies the bundle.

A tar bundle has fixed times and a fixed order, so the same content gives the same bytes.

Reading is strict. These are errors: a file that isn't in the manifest, a missing required file, a duplicate or unknown JSON key, invalid UTF-8, a link, a path that isn't expected, a reference to something that isn't there, and a replay level that the files don't support.

## Extensions

`extensions` in a report or manifest can hold your own data, under a name such as `example.org:ticket`, with a domain that you control. Readers keep it and ignore it. It is not part of any claim ID.

## Versions

The schema version is separate from the tool version.

- The minor number goes up for new optional fields.
- The major number goes up when a meaning or a required field changes. Claim IDs then change as well.
- Readers refuse other major versions and newer minor versions. They never drop a field quietly and carry on.
- Before 1.0 a minor version may still break things. The changelog says so when it happens.

Each version keeps its schemas and examples in this repository.
