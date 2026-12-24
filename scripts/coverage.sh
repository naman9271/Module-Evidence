#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

minimum=80
profile=$(mktemp)
trap 'rm -f "$profile"' EXIT
for package in config evidence internal/identity internal/claims internal/analyze internal/archive internal/integrity/gosum internal/integrity/sumdb internal/policy; do
  go test -coverpkg="./$package" -coverprofile="$profile" ./config ./evidence ./inspector "./$package" >/dev/null
  percent=$(go tool cover -func="$profile" | awk '/^total:/ { sub("%", "", $3); print $3 }')
  echo "$package $percent%"
  if awk "BEGIN { exit !($percent < $minimum) }"; then
    echo "$package is below $minimum%" >&2
    exit 1
  fi
done
