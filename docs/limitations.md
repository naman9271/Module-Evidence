# Known limitations

## Codes in reports

Reports, bundles and inventories carry these codes under `limitations`, `incomplete_cause` or `diagnostics`.

### Limitations

| Code | Meaning |
|---|---|
| `checksum_log_proof_not_included` | The log was checked online at most. Someone else can't repeat that check offline. |
| `checksum_log_post_quantum_signature_not_verified` | This build can check only one of the two signatures of the log |
| `info_metadata_unauthenticated` | Time and origin come from the mirror and are not covered by the checksum log |
| `version_metadata_not_collected` | Local files were used and no `.info` file was given |
| `zip_not_analysed_limit_exceeded` | The zip is over a size limit, so nothing inside was read |
| `license_candidates_truncated` | More candidate files than `max_candidates`; the rest was not read |
| `license_declarations_truncated` | More than 32 different SPDX tags in one file, or 500 in the module. The rest was not recorded. |
| `license_file_oversized` | A file over `max_file_bytes` was hashed but not matched |
| `source_header_file_list_truncated` | The claim counts all files with this expression but lists only the first 500 |
| `deps_dev_has_no_record` | deps.dev doesn't know the version |
| `deps_dev_unavailable` | deps.dev was asked and couldn't be read |
| `lifecycle_observation_is_time_bound` | Retraction and deprecation can change any day |
| `controlling_manifest_not_authenticated` | The go.mod file that retraction data comes from was not confirmed by the log |
| `claims_withheld_after_integrity_failure` | An integrity check failed, so there are no findings about the content |
| `cache_quota_exceeded` | The cache is full and a file could not be kept |
| `no_report_collected` | A dataset record without a report |

### Bundles

| Code | Meaning |
|---|---|
| `manifest_is_not_signed` | Compare the manifest digest with one you received separately |
| `absent_files_cannot_be_checked` | Some files are listed by digest only |
| `some_reports_lack_replay_inputs` | A full bundle in which not every report can be replayed |
| `mutable_sources_are_not_refreshed` | Replay uses the recorded answers of external services |
| `checksum_log_proof_check_is_experimental` | The L3 check was used |

### Inventories

| Code | Meaning |
|---|---|
| `module_list_is_not_a_package_or_binary_inventory` | A listed module may not be part of any program you build |
| `source_list_is_trusted_as_supplied` | The tool can't check who made the list |
| `workspace_selection_may_differ_from_each_module_alone` | The list was made with a `go.work` file |
| `no_main_module_in_input` | The list doesn't say which module it belongs to |
| `some_modules_cannot_be_collected` | Local replacements, for example |
| `some_baseline_lines_were_not_usable` | `go.sum` has lines that could not be read |

### Causes of incomplete collection

These are made of a file and a reason, such as `zip_not_found` or `sumdb_timeout`. Further ones are:

| Code | Meaning |
|---|---|
| `zip_limit_exceeded` | The unpacked content is over a limit |
| `license_candidate_limit_exceeded` | See `license_candidates_truncated` |
| `sumdb_local_cache_error` | The local copy of the log could not be read or written, so the log was not used |
| `license_declaration_limit_exceeded` | See `license_declarations_truncated` |
| `deps_dev_malformed`, `lifecycle_unreadable` | The answer could not be understood |
| `local_storage_error`, `internal_error`, `invalid_module`, `interrupted` | There is no report for this module. The message on standard error has the details, which are kept out of the output because they can contain local paths. |
| `cache_entry_corrupt` | A cached file did not match its digest. It was fetched again or left out. |

## Licences

- Licences are detected in files with typical names only. Text in a README or in a source comment is not found, apart from `SPDX-License-Identifier` lines in Go files.
- The matcher doesn't know every text. In the reviewed corpus it missed the Business Source License in Terraform 1.6.0.
- File names decide which files are read, so a document with "license" at the start of its name can show up as "text not identified".
- There is no statement about the licence of a whole module, on purpose.
- The Go zip rules make it impossible to tell whether a nested module has its own `LICENSE` or a copy from the repository root.

## Verification

- L3 is experimental and has not been reviewed by someone outside the project.
- A matching checksum log doesn't rule out that the log shows different histories to different people.
- The repository named by the mirror is recorded but not compared with the module content.
- Bundles are not signed.

## Selection

- Versions are never resolved. Give exact ones.
- Vendored copies and local replacements are listed but not collected. The files in a `vendor` folder can differ from the published module.
- An inventory describes a module graph, not the packages or the programs built from it.

## SBOMs

- Only CycloneDX 1.6 JSON is written. Every other format, and every signed file, gets a sidecar.
- Package URLs for Go are lower case. Two modules whose paths differ only in case are never matched by guessing.

## Network

- `HTTP_PROXY` and `HTTPS_PROXY` are not used.
- Servers that need a login are not supported.
- Rate limits are per process. Several processes at once add up.

## Not built

Reading build information from Go binaries, comparing modules with a Git revision or Software Heritage, vulnerability data, other package ecosystems and an HTTP API. See the [roadmap](roadmap.md).
