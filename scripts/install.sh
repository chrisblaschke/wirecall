#!/bin/sh
set -eu

die() {
  printf 'wirecall: %s\n' "$*" >&2
  exit 1
}

version=v0.4.0
case $# in
  0) ;;
  2) [ "$1" = --version ] || die 'usage: install.sh [--version v0.4.0|latest]'
     version=$2 ;;
  *) die 'usage: install.sh [--version v0.4.0|latest]' ;;
esac
base=https://github.com/chrisblaschke/wirecall/releases
if [ "$version" = latest ]; then
  base=$base/latest/download
else
  case "$version" in
    ''|*[!a-zA-Z0-9._+-]*) die 'invalid release version' ;;
  esac
  version=v${version#v}
  case "$version" in
    v[0-9]*) base=$base/download/$version ;;
    *) die 'expected a version such as v0.4.0' ;;
  esac
fi

case $(uname -s) in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) die 'supported systems are Linux and macOS' ;;
esac
case $(uname -m) in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) die 'supported architectures are amd64 and arm64' ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
  digest() { sha256sum < "$1"; }
elif command -v shasum >/dev/null 2>&1; then
  digest() { shasum -a 256 < "$1"; }
else
  die 'install sha256sum or shasum to verify the release'
fi
command -v curl >/dev/null 2>&1 || die 'curl is required'
command -v tar >/dev/null 2>&1 || die 'tar is required'

dest=${WIRECALL_INSTALL_DIR:-"$HOME/.local/bin"}
mkdir -p "$dest"
dest=$(CDPATH='' cd "$dest" && pwd -P)
[ ! -d "$dest/wirecall" ] || die "$dest/wirecall is a directory"
tmp=$(mktemp -d "$dest/.wirecall.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

archive=wirecall_${os}_${arch}.tar.gz
for file in checksums.txt "$archive"; do
  curl -qfsSL --proto '=https' --proto-redir '=https' --retry 3 -o "$tmp/$file" "$base/$file"
done
expected=$(awk -v file="$archive" '
  $2 == file && NF == 2 { count++; hash=$1 }
  END { if (count != 1 || length(hash) != 64 || hash ~ /[^0-9a-f]/) exit 1; print hash }
' "$tmp/checksums.txt") || die "missing or invalid checksum for $archive"
actual=$(digest "$tmp/$archive")
[ "${actual%% *}" = "$expected" ] || die "SHA-256 mismatch for $archive"

# Optional: uncomment to verify the GitHub Actions build provenance before extraction.
# gh attestation verify "$tmp/$archive" --repo chrisblaschke/wirecall

# Write just the named member to a temporary file on the destination filesystem.
tar -xOzf "$tmp/$archive" wirecall > "$tmp/wirecall"
[ -s "$tmp/wirecall" ] || die 'empty release binary'
chmod 755 "$tmp/wirecall"
hash=$(digest "$tmp/wirecall")
mv -f "$tmp/wirecall" "$dest/wirecall"
printf 'Installed %s/wirecall\nBinary SHA-256  %s\n' "$dest" "${hash%% *}"
