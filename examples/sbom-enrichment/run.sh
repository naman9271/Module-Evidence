#!/bin/sh
set -eu

tool=${MODULEEVIDENCE:-moduleevidence}
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
out=${1:-$(mktemp -d)}

"$tool" enrich "$root/testdata/sbom/app.cdx.json" --evidence "$root/testdata/bundles/before.bundle" --out "$out/enriched.cdx.json"
echo "BOM:     $out/enriched.cdx.json"
echo "sidecar: $out/enriched.cdx.json.evidence.json"
