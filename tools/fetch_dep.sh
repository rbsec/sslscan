#!/bin/sh
# Downloads a source release, checks its SHA-256 and unpacks it, unless that was already done.
# Usage: fetch_dep.sh <url> <sha256> <directory> [tag]
# The tag names the way it will be built: another one starts again from clean sources.
set -eu

url=$1 sha256=$2 dir=$3
stamp="$sha256 ${4:-}"
if [ -f "$dir/.fetched" ] && [ "$(cat "$dir/.fetched")" = "$stamp" ]; then
  exit 0
fi

tmp=$(mktemp -d "$dir.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
echo "Downloading $url"
if command -v curl >/dev/null; then
  curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 -o "$tmp/src.tar.gz" "$url"
else
  wget -q -O "$tmp/src.tar.gz" "$url"
fi

if command -v sha256sum >/dev/null; then
  actual=$(sha256sum "$tmp/src.tar.gz")
else
  actual=$(shasum -a 256 "$tmp/src.tar.gz")
fi
if [ "${actual%% *}" != "$sha256" ]; then
  echo "ERROR: $url has SHA-256 ${actual%% *}, expected $sha256" >&2
  exit 1
fi

mkdir "$tmp/src"
tar -xzf "$tmp/src.tar.gz" -C "$tmp/src" --strip-components=1
echo "$stamp" > "$tmp/src/.fetched"
rm -rf "$dir"
mv "$tmp/src" "$dir"
