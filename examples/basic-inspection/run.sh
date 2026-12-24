#!/bin/sh
set -eu

tool=${MODULEEVIDENCE:-moduleevidence}
module=${1:-golang.org/x/mod@v0.22.0}
out=${2:-$(mktemp -d)}

"$tool" inspect "$module" --strict --bundle full --out "$out/evidence.bundle"
"$tool" verify "$out/evidence.bundle" --replay
echo "bundle: $out/evidence.bundle"
