# Data dictionary

All files are UTF-8. The `.ndjson` files hold one JSON object per line. The matching JSON Schemas are `dataset-record`, `dataset-claim`, `dataset-manifest`, `correction` and `corpus`, version 0.1.0.

## records.ndjson

One line for every module version in `corpus.json`, including the ones that failed.

| Field | Meaning |
|---|---|
| `module` | Ecosystem, module path, exact version and package URL. The path keeps its original letter case. The package URL is lower case by its own rules, so join on `path` and `version`. |
| `stratum` | The sampling group from `corpus.json`. |
| `status` | `complete`, `incomplete` (something requested could not be read) or `rejected` (an integrity check failed). |
| `reason` | Causes for an incomplete or rejected record. |
| `observed_at` | When collection of this module started. |
| `artifacts` | Kind, SHA-256, size and, for zip and go.mod files, the Go `h1` hash. The files themselves are not included. |
| `claim_ids` | Sorted IDs of the claims in `claims.ndjson` for this module. |
| `semantic_digest` | SHA-256 over the sorted claim IDs. Two runs with the same digest made the same claims. |
| `sources` | What was read, from where and when, with attribution. |
| `detector` | Licence detector, version, settings digest and SPDX list version. |
| `assurance` | Separate results for file structure, go.sum, checksum log, origin and licence evidence. There is no total score. |
| `comparisons` | Results of comparing claims from different sources. |
| `limitations` | Codes that say what the record does not establish. |

## claims.ndjson

| Field | Meaning |
|---|---|
| `module` | Path and version, the join key to `records.ndjson`. |
| `claim.id` | SHA-256 of the claim content. It does not depend on when the claim was observed. |
| `claim.predicate` | What is claimed, for example `license.detected` or `integrity.zip_hash`. |
| `claim.scope` | What the claim is about: one file, the module zip, the module version, a source revision or the module line. |
| `claim.value` | Typed value. Unused fields are absent. |
| `claim.source` | Who or what made the claim. |
| `claim.evidence` | SHA-256 digests of the files or responses behind it. |
| `redacted_fields` | Free text left out of the public copy: `rationale` of retractions and deprecations, and `raw_text`, `expression` and `other_ids` of tags that are not valid SPDX. The claim ID still belongs to the full claim, so it cannot be recomputed from the redacted line. |

## Predicates

| Predicate | Meaning |
|---|---|
| `integrity.zip_hash`, `integrity.mod_hash` | Go `h1` hash that was computed locally. |
| `file.present` | A licence, notice or similar file exists in the zip. |
| `license.detected` | What the detector found in one file. Not a statement about the whole module. |
| `license.declared` | An `SPDX-License-Identifier` line, with the file or files that carry it. |
| `license.asserted` | What another source reports for the version. |
| `license.search` | Whether the search for candidate files found any. |
| `origin.claimed` | Repository named by the module mirror or another source. Not verified against the repository. |
| `lifecycle.retraction`, `lifecycle.deprecation` | State seen in the go.mod of the controlling version on the observation date. |
| `manifest.synthesized` | The served go.mod was generated because the zip has none. |

## corrections.ndjson

Claims are never deleted without a trace. A line here withdraws a claim or names its replacement, with a date and an explanation. The withdrawn claim ID may belong to an earlier dataset version.

## manifest.json

Counts and quality figures are given as numerators and denominators. `same_scope_disagreements` is only meaningful against `comparable_pairs`. `capture_digest` identifies the evidence bundle that the files were built from.
