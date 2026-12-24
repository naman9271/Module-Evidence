# Configuration

One YAML file holds both settings and policy. Name it with `--config`, or with `--policy` for `policy check`. Flags win over the file, and the file wins over the defaults. Unknown keys are an error. The digest of the settings that were used is recorded in every report.

This is the full file with its default values:

```yaml
version: 1
name: default-v1
network:
  public_only: true
  proxy_url: https://proxy.golang.org
  deps_dev_url: https://api.deps.dev
  allowed_hosts: [proxy.golang.org, sum.golang.org, api.deps.dev]
  redirect_hosts: [storage.googleapis.com]
  local_hosts: []
  private_patterns: []
  no_sumdb_patterns: []
  workers: 4
  connections_per_host: 2
  requests_per_second_per_host: 2
  attempts: 3
  timeout_seconds: 30
  archive_timeout_seconds: 120
  user_agent: ""
sources:
  sumdb: true
  sumdb_proof: false
  deps_dev: false
  lifecycle: false
limits:
  max_zip_bytes: 104857600
  max_uncompressed_bytes: 262144000
  max_zip_entries: 100000
  max_metadata_bytes: 4194304
  cache_bytes: 2147483648
verification:
  require_authenticated_public_sumdb: false
  fail_on_hash_mismatch: true
  require_complete_collection: true
  require_offline_replay: false
  manifest_mismatch: review
license:
  detector: google/licensecheck@v0.3.1
  min_coverage_percent: 75
  max_file_bytes: 1048576
  max_candidates: 500
  source_headers: true
  unknown: review
  same_scope_disagreement: review
  missing_notice: report
lifecycle:
  retracted: review
  deprecated: report
export:
  include_source_archives: false
  include_license_text: false
  redact_local_paths: true
  telemetry: false
exceptions: []
```

## Network

`allowed_hosts` are the only servers the tool talks to. `redirect_hosts` can be reached through a redirect from an allowed host, never directly. The Go mirror needs `storage.googleapis.com` for large zips.

`local_hosts` lists `host:port` pairs that may use plain HTTP and private addresses. All other hosts need HTTPS and a public address.

Modules that match `private_patterns` are never sent to a server. `GOPRIVATE` and `GONOPROXY` are added to this list, and `GONOSUMDB` to `no_sumdb_patterns`. See [privacy](privacy.md).

## Limits

These are limits of this tool, not of Go. A module that goes over one is reported as incomplete, not as invalid. `google.golang.org/api` v0.276.0 is an example: it unpacks to about 379 MB. Raise `max_uncompressed_bytes` to analyse it. The limits that were used are part of the report.

## Trust root

The key of `sum.golang.org` is built in. A `verification.sumdb` block replaces it, for a private checksum log or for tests:

```yaml
verification:
  sumdb:
    name: sum.example.org
    url: https://sum.example.org
    keys: ["sum.example.org+..."]
```

## Policy rules

Each rule has an action: `ignore`, `report`, `review` or `fail`. Only `fail` changes the exit code. The integrity and collection rules are switched on or off in the `verification` block.

| Rule | Set by | Triggers when |
|---|---|---|
| `integrity.hash_mismatch` | `fail_on_hash_mismatch` | A computed hash differs from `go.sum` or the checksum log, or these two differ from each other |
| `integrity.invalid_artifact` | always fails | The zip breaks the Go rules or the metadata names another version |
| `integrity.log_authentication_failed` | always fails | The answer of the checksum log has no valid signature or proof |
| `integrity.authenticated_log_required` | `require_authenticated_public_sumdb` | There is no authenticated match for the zip or the go.mod file |
| `integrity.manifest_mismatch` | `manifest_mismatch` | The served go.mod file differs from the one inside the zip |
| `collection.incomplete` | `require_complete_collection` | Something that was asked for is missing |
| `replay.not_available` | `require_offline_replay` | The evidence cannot be replayed offline |
| `license.unknown` | `unknown` | Licence evidence is missing, incomplete or ambiguous |
| `license.same_scope_disagreement` | `same_scope_disagreement` | Two sources name different licences for the same thing |
| `license.notice_not_observed` | `missing_notice` | Apache-2.0 text without a NOTICE file. Usually harmless. |
| `lifecycle.retracted` | `retracted` | The version was retracted when it was looked up |
| `lifecycle.deprecated` | `deprecated` | The module was deprecated when it was looked up |

`--strict` turns on `require_authenticated_public_sumdb`, `fail_on_hash_mismatch` and `require_complete_collection`, and sets `manifest_mismatch` to `fail`. It has nothing to do with licences.

## Exceptions

An exception accepts one finding, or one rule for one module version, until a date:

```yaml
exceptions:
  - finding: "sha256:<finding ID from policy check>"
    reason: "Read LICENSE by hand, it is MIT with a changed title"
    owner: legal-review
    created: "2026-12-01"
    expires: "2027-06-30"
  - match:
      rule: license.unknown
      module: example.org/legacy
      version: v1.2.3
    reason: "Written permission on file"
    owner: legal-review
    created: "2026-12-01"
    expires: "2027-06-30"
```

`reason`, `owner` and both dates are required. `version` and `scope` narrow a `match`; without a version it covers every version of the module, so prefer to name one. There are no wildcards.

An accepted finding stays in the output with its reason. The exception has no effect before its `created` date, and after the expiry date the finding counts again. Exceptions that match nothing are listed, so that you can remove them.

A finding ID is made from the rule, the exact module version and the scope. It stays the same from run to run, and an update of the module gets a new one.

Three rules can't be excepted or put in a baseline: `integrity.hash_mismatch`, `integrity.invalid_artifact` and `integrity.log_authentication_failed`.
