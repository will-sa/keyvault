#!/bin/sh
# Write the Homebrew formula for a released version into a tap checkout.
#
#   scripts/update-formula.sh <owner> <version> <tap-dir>
#   scripts/update-formula.sh acme 0.2.0 ../homebrew-tap
#
# It downloads the release archive (keyvault-<version>-darwin-universal.tar.gz
# attached to GitHub release v<version>) to compute its checksum. Set URL to
# use another location, e.g. file:///... for local tests.
set -eu
owner=${1:?owner}; version=${2:?version (X.Y.Z)}; tap=${3:?tap checkout dir}
version=${version#v}
url=${URL:-https://github.com/$owner/keyvault/releases/download/v$version/keyvault-$version-darwin-universal.tar.gz}
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
if [ -n "${ARCHIVE:-}" ]; then
  cp "$ARCHIVE" "$tmp"
elif [ -n "${GH_TOKEN:-}" ]; then
  curl -fsSL -H "Authorization: Bearer $GH_TOKEN" -H 'Accept: application/octet-stream' "$url" -o "$tmp"
else
  curl -fsSL "$url" -o "$tmp"
fi
sha=$(shasum -a 256 "$tmp" | cut -d' ' -f1)
mkdir -p "$tap/Formula"
sed -e "s|@OWNER@|$owner|g" -e "s|@URL@|$url|g" -e "s|@VERSION@|$version|g" -e "s|@SHA256@|$sha|g" \
  "$(dirname "$0")/../packaging/homebrew/keyvault.rb.tmpl" > "$tap/Formula/keyvault.rb"
echo "wrote $tap/Formula/keyvault.rb ($version, sha256 $sha)"
