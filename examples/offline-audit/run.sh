#!/bin/sh
set -eu

tool=${MODULEEVIDENCE:-moduleevidence}
samples=$(CDPATH= cd -- "$(dirname -- "$0")/../../testdata/bundles" && pwd)
pin=$(cat "$samples/full.bundle.digest")

echo "== full bundle, replayed and checked against a pinned manifest digest"
"$tool" verify "$samples/full.bundle" --config "$samples/config.yaml" --manifest-pin "$pin" --replay

echo "== minimal bundle, digests only"
"$tool" verify "$samples/minimal.bundle" --config "$samples/config.yaml"

echo "== tampered bundle, must be refused"
code=0
"$tool" verify "$samples/tampered.bundle" --config "$samples/config.yaml" --replay || code=$?
if [ "$code" -ne 4 ]; then
  echo "expected exit code 4, got $code" >&2
  exit 1
fi
echo "refused with exit code 4 as expected"
