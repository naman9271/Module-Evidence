#!/bin/sh
set -eu

tool=${MODULEEVIDENCE:-moduleevidence}
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
samples=$(CDPATH= cd -- "$here/../../testdata/bundles" && pwd)
before=${1:-$samples/before.bundle}
after=${2:-$samples/after.bundle}

echo "== what changed"
"$tool" diff "$before" "$after"

echo "== policy, ignoring findings that existed before"
"$tool" policy check "$after" --policy "$here/policy.yaml" --baseline "$before"
