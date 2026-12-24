#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

version=${1:?usage: scripts/release.sh vX.Y.Z}
declared=$(sed -n 's/^const Tool = "\(.*\)"$/\1/p' internal/version/version.go)
if [ "$version" != "v$declared" ]; then
  echo "version $version does not match the source, which says v$declared" >&2
  exit 1
fi
if [ -e dist ]; then
  echo "dist already exists; move it away first" >&2
  exit 1
fi
mkdir dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os=${target%/*}
  arch=${target#*/}
  suffix=""
  if [ "$os" = windows ]; then
    suffix=.exe
  fi
  echo "building $target"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w -buildid=" -o "dist/moduleevidence_${version}_${os}_${arch}${suffix}" ./cmd/moduleevidence
done
go run github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0 app -json -licenses -noserial -notimestamp -main cmd/moduleevidence -output "dist/moduleevidence_${version}.cdx.json" .
notices=$(mktemp -d)
cp LICENSE NOTICE "$notices/"
go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' ./cmd/moduleevidence | sort -u | while read -r path dir; do
  mkdir -p "$notices/$path"
  find "$dir" -maxdepth 1 -type f \( -name 'LICENSE*' -o -name 'NOTICE*' -o -name 'PATENTS*' \) -exec cp {} "$notices/$path/" \;
done
pack() {
  tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX -cf - "$@" | gzip -n
}
pack -C "$notices" . > "dist/moduleevidence_${version}_licences.tar.gz"
pack -C schema v0.1 examples > "dist/moduleevidence_${version}_schemas.tar.gz"
(cd dist && sha256sum -- * > ../SHA256SUMS.tmp && mv ../SHA256SUMS.tmp SHA256SUMS)
cat dist/SHA256SUMS
