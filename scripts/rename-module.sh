#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

old=$(go list -m)
new=${1:?usage: scripts/rename-module.sh example.org/new/path}
grep -rlF "$old" --include='*.go' --include='go.mod' --include='*.md' --include='*.yml' . | while read -r file; do
  sed "s#$old#$new#g" "$file" > "$file.tmp"
  cat "$file.tmp" > "$file"
  rm -f "$file.tmp"
done
gofmt -w .
go build ./...
echo "renamed $old to $new"
