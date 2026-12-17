#!/usr/bin/env bash
# Render Formula/wirecall.rb for chrisblaschke/homebrew-tap from a release
# version and checksums.txt produced by scripts/build-release.sh.
#
# Usage:
#   scripts/render-homebrew-formula.sh <version> <checksums.txt> [output-file]
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "Usage: $0 <version> <checksums.txt> [output-file]" >&2
  exit 1
fi

version="${1#v}"
checksums="$2"
output="${3:-}"

if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Invalid release version (expected X.Y.Z): $1" >&2
  exit 1
fi
if [[ ! -f $checksums ]]; then
  echo "Checksums file not found: $checksums" >&2
  exit 1
fi

lookup_sha() {
  local archive="$1"
  local sha
  sha=$(awk -v target="$archive" '$2 == target || $2 == "*"target { print $1; exit }' "$checksums")
  if [[ ! $sha =~ ^[0-9a-f]{64}$ ]]; then
    echo "Missing or invalid SHA-256 for $archive in $checksums" >&2
    exit 1
  fi
  printf '%s' "$sha"
}

sha_darwin_arm64=$(lookup_sha "wirecall_darwin_arm64.tar.gz")
sha_darwin_amd64=$(lookup_sha "wirecall_darwin_amd64.tar.gz")
sha_linux_arm64=$(lookup_sha "wirecall_linux_arm64.tar.gz")
sha_linux_amd64=$(lookup_sha "wirecall_linux_amd64.tar.gz")

render() {
  cat <<EOF
class Wirecall < Formula
  desc "Research people, companies and the web from the terminal"
  homepage "https://github.com/chrisblaschke/wirecall"
  version "${version}"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/chrisblaschke/wirecall/releases/download/v#{version}/wirecall_darwin_arm64.tar.gz"
      sha256 "${sha_darwin_arm64}"
    end
    on_intel do
      url "https://github.com/chrisblaschke/wirecall/releases/download/v#{version}/wirecall_darwin_amd64.tar.gz"
      sha256 "${sha_darwin_amd64}"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/chrisblaschke/wirecall/releases/download/v#{version}/wirecall_linux_arm64.tar.gz"
      sha256 "${sha_linux_arm64}"
    end
    on_intel do
      url "https://github.com/chrisblaschke/wirecall/releases/download/v#{version}/wirecall_linux_amd64.tar.gz"
      sha256 "${sha_linux_amd64}"
    end
  end

  def install
    bin.install "wirecall"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/wirecall version")
    system bin/"wirecall", "verify", "--origins"
  end
end
EOF
}

if [[ -n $output ]]; then
  mkdir -p "$(dirname "$output")"
  render > "$output"
else
  render
fi
