# Dataset

Facts about 340 published Go module versions: hashes, licence files, detected and reported licences, repository and lifecycle statements. Each statement has its source, its scope and the digest of the bytes behind it.

| Directory | Modules | Use |
|---|---:|---|
| [v0.1.0/reviewed](v0.1.0/reviewed) | 40 | Difficult cases, picked by hand |
| [v0.1.0/snapshot](v0.1.0/snapshot) | 300 | Random sample from the dependencies of eleven programs |

Read [how they were chosen](../corpus/methodology.md) before you compute a rate from them. This is not a list of all Go modules, and it is not a licence database.

## Files

| File | Content |
|---|---|
| `records.ndjson` | One line per module version, including the ones that failed |
| `claims.ndjson` | One line per statement |
| `corrections.ndjson` | Withdrawn or replaced statements. Empty so far. |
| `corpus.json` | The list that was asked for |
| `manifest.json` | Version, counts, attribution, digests |
| `DATA_DICTIONARY.md`, `RIGHTS.md` | Fields and terms |
| `SHA256SUMS` | Checksums of all files |

[QUERIES.md](QUERIES.md) has examples for `jq`.

## Licence

CC-BY-4.0 for the compilation. See `RIGHTS.md` in each directory. Module source and licence texts are not included, and no rights to them are given.

Attribution: "ModuleEvidence dataset v0.1.0, with data from the Go module mirror, the Go checksum database and deps.dev (Google, CC-BY 4.0)".

## Checking and rebuilding

```sh
moduleevidence dataset validate dataset/v0.1.0/reviewed
```

This checks the checksums, the schemas and that every reference resolves.

A dataset is built from a capture, which holds everything that was downloaded for it. The same capture always gives the same bytes. The capture itself has texts by other people and isn't published, so you have two ways to check the data:

- Look at single modules. `moduleevidence inspect` with the same version gives the same claim IDs for hashes, files and detected licences.
- Collect everything again. This needs a few minutes and the network:

  ```sh
  moduleevidence dataset build --manifest corpus/manifests/reviewed-v0.1.0.json --depsdev --lifecycle --out again
  ```

  Hashes, files and detections should be equal. Statements by deps.dev and lifecycle data can change, and times will.

## Corrections

If a statement is wrong, open a "dataset correction" issue with the claim ID and what you found. To ask for something to be removed, use the same way or the private contact in [SECURITY.md](../SECURITY.md).

A wrong statement isn't deleted in silence. The next version lists it in `corrections.ndjson` with a date and a reason, and names the replacement if there is one. If something has to go for legal or privacy reasons, the content is removed and only the claim ID and the reason stay.
