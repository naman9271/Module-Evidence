# Queries

These use [jq](https://jqlang.org) and are run inside a dataset directory. Each line of the `.ndjson` files is one JSON object, so other tools that read NDJSON work too.

Which modules could not be collected, and why?

```sh
jq -r 'select(.status != "complete") | [.module.path, .module.version, .reason] | @tsv' records.ndjson
```

Which licences were detected, and in how many files?

```sh
jq -r 'select(.claim.predicate == "license.detected") | .claim.value.spdx_candidates // [] | .[]' claims.ndjson | sort | uniq -c | sort -rn
```

This counts files, not modules. A module can have many.

Which licence files did the detector not recognise?

```sh
jq -r 'select(.claim.predicate == "license.detected" and .claim.value.determination == "unidentified")
  | "\(.module.path)@\(.module.version) \(.claim.scope.path)"' claims.ndjson
```

Where do deps.dev and the detector name different sets of licences?

```sh
jq -r '.module as $m | .comparisons[]?
  | select(.topic == "license" and (.rationale | contains("identifier sets are the same") | not))
  | "\($m.path)@\($m.version): \(.rationale)"' records.ndjson
```

A difference is not a mistake on either side. The two speak about different things: one about the version, the other about single files.

Which modules were deprecated when the data was collected?

```sh
jq -r 'select(.claim.predicate == "lifecycle.deprecation" and .claim.value.status == "deprecated")
  | "\(.module.path)@\(.module.version)"' claims.ndjson
```

All claims about one module:

```sh
jq -c 'select(.module.path == "golang.org/x/mod") | .claim | [.predicate, .scope, .value]' claims.ndjson
```

Share of records that are complete:

```sh
jq '.quality | "\(.coverage_numerator) of \(.coverage_denominator)"' manifest.json
```
