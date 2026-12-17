#!/usr/bin/env bash
# Release runner: Linux with GNU tar, gzip, zip and sha256sum.
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:?Pass a new output directory}
if command -v go >/dev/null && go version >/dev/null 2>&1; then
  golang=(go)
elif command -v mise >/dev/null; then
  golang=(mise x go@1.26.11 -- go)
else
  echo 'Install Go 1.26.11 or mise.' >&2
  exit 1
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export CGO_ENABLED=0 GOWORK=off TZ=UTC LC_ALL=C
umask 022

for build in first second; do
  dir="$tmp/$build"
  mkdir "$dir"
  export GOCACHE="$dir/cache"
  for os in linux darwin windows; do
    for arch in amd64 arm64; do
      name="wirecall_${os}_${arch}"
      echo "$build build of $name"
      exe=wirecall
      if [[ $os == windows ]]; then exe=wirecall.exe; fi
      GOOS="$os" GOARCH="$arch" "${golang[@]}" build -trimpath -buildvcs=false \
        -ldflags="-s -w" -o "$dir/$exe" ./cmd/wirecall
      if [[ $os == windows ]]; then
        # ZIP timestamps start in 1980. Strip extra fields, including UID/GID.
        touch -t 198001010000 "$dir/$exe"
        (cd "$dir" && zip -Xq "$name.zip" "$exe")
      else
        tar -C "$dir" --format=ustar --mtime=@0 --owner=0 --group=0 --numeric-owner \
          --mode=0755 -cf - "$exe" | gzip -n > "$dir/$name.tar.gz"
      fi
    done
  done
  (cd "$dir" && sha256sum wirecall_*.tar.gz wirecall_*.zip > checksums.txt)
done
(cd "$tmp/second" && sha256sum --check "$tmp/first/checksums.txt")
mkdir "$out"
mv "$tmp/first/"{*.tar.gz,*.zip,checksums.txt} "$out/"
