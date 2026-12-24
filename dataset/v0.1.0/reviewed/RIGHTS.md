# Rights and attribution

The dataset holds facts about published module versions: hashes, sizes, file names, licence identifiers, repository addresses and comparison results.

It does not hold module source, licence texts, notice texts, retraction messages or raw API responses. No rights to those are granted here. Get them from their publishers under their own terms.

| Source | What is taken from it | Terms |
|---|---|---|
| Go module mirror | Hashes, sizes, file names, version and origin metadata | Facts derived from files that keep their own licences |
| Go checksum database | Result of comparing hashes | Factual comparison |
| deps.dev | Licence identifiers and repository links, reformatted | Generated data is offered by Google under CC-BY 4.0 |
| SPDX License List | Identifiers only | Identifiers from the SPDX project |

The compilation is offered under the licence named in `manifest.json`. That choice covers only what the dataset authors can license.

Repository addresses can contain user or organisation names, because Go module paths do. No other personal data is collected on purpose.

To ask for a correction or removal, open an issue in the project repository or use the private contact in `SECURITY.md`. Corrections are published in `corrections.ndjson`.
