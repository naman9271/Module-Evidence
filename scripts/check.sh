#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then
  echo "not formatted:" >&2
  echo "$unformatted" >&2
  exit 1
fi
go mod tidy -diff
go mod verify
for target in linux/amd64 linux/arm64 darwin/arm64 windows/amd64; do
  echo "vet $target"
  GOOS=${target%/*} GOARCH=${target#*/} go vet ./...
done
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
