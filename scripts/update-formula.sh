#!/bin/sh
# Write the cross-platform Homebrew formula into a tap checkout.
#
#   scripts/update-formula.sh <owner> <version> <tap-dir>
#   ARCHIVE_DIR=dist scripts/update-formula.sh acme 0.3.1 ../homebrew-tap
#
# ARCHIVE_DIR may point to the three local release archives. Otherwise,
# download them from the GitHub Release using gh (supports private repos).
set -eu
owner=${1:?owner}
version=${2:?version (X.Y.Z)}
tap=${3:?tap checkout dir}
version=${version#v}
archive_dir=${ARCHIVE_DIR:-}
if [ -z "$archive_dir" ]; then
  archive_dir=$(mktemp -d)
  trap 'rm -rf "$archive_dir"' EXIT
  gh release download "v$version" --repo "$owner/keyvault" \
    --pattern "keyvault-$version-*.tar.gz" --dir "$archive_dir"
fi

checksum() {
  sum=$(shasum -a 256 "$archive_dir/keyvault-$version-$1.tar.gz") || return 1
  printf '%s\n' "${sum%% *}"
}

darwin=$(checksum darwin-universal)
amd64=$(checksum linux-amd64)
arm64=$(checksum linux-arm64)
base_url="https://github.com/$owner/keyvault/releases/download/v$version/keyvault-$version"
mkdir -p "$tap/Formula"
sed -e "s|@OWNER@|$owner|g" \
  -e "s|@VERSION@|$version|g" \
  -e "s|__BASE_URL__|$base_url|g" \
  -e "s|@SHA256_DARWIN@|$darwin|g" \
  -e "s|@SHA256_AMD64@|$amd64|g" \
  -e "s|@SHA256_ARM64@|$arm64|g" \
  "$(dirname "$0")/../packaging/homebrew/keyvault.rb.tmpl" > "$tap/Formula/keyvault.rb"
printf 'wrote %s/Formula/keyvault.rb (%s)\n' "$tap" "$version"
