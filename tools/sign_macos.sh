#!/bin/bash
# Signs a macOS binary with a Developer ID certificate and has Apple notarize it.  For the release workflow, which
# gives the secrets that setup_macos_signing.sh stored.
#
#   sign_macos.sh <binary>
set -euo pipefail
umask 077

binary=$1
: "${MACOS_CERTIFICATE:?}" "${MACOS_CERTIFICATE_PASSWORD:?}" "${NOTARY_KEY:?}" "${NOTARY_KEY_ID:?}" "${NOTARY_ISSUER_ID:?}"
if [ "${GITHUB_ACTIONS:-}" != true ]; then
  echo "This changes the list of keychains, so it only runs on GitHub." >&2
  exit 1
fi

tmp=$(mktemp -d)
keychain=$tmp/signing.keychain-db
cleanup() {
  security delete-keychain "$keychain" 2>/dev/null || true
  rm -rf "${tmp:?}"
}
trap cleanup EXIT

printf '%s' "$MACOS_CERTIFICATE" | base64 -D > "$tmp/certificate.p12"
printf '%s\n' "$NOTARY_KEY" > "$tmp/notary.p8"
password=$(/usr/bin/openssl rand -hex 24)
security create-keychain -p "$password" "$keychain"
security set-keychain-settings -t 3600 "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import "$tmp/certificate.p12" -k "$keychain" -f pkcs12 -P "$MACOS_CERTIFICATE_PASSWORD" -T /usr/bin/codesign > /dev/null
security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$keychain" > /dev/null
security list-keychains -d user -s "$keychain" # The runner is thrown away afterwards.

identity=$(security find-identity -v -p codesigning "$keychain" | awk '/"Developer ID Application: / { print $2; exit }')
if [ -z "$identity" ]; then
  echo "::error::There is no valid Developer ID Application certificate.  Has it expired?"
  exit 1
fi
codesign --force --sign "$identity" --keychain "$keychain" --identifier io.github.sourcefrenchy.sslscan-pqc \
  --options runtime --timestamp "$binary"
# 1.2.840.113635.100.6.1.13 marks a Developer ID Application certificate.
codesign --verify --strict -R='anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists' "$binary"

ditto -c -k "$binary" "$tmp/sslscan.zip"
notary=(--key "$tmp/notary.p8" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER_ID")
xcrun notarytool submit "$tmp/sslscan.zip" "${notary[@]}" --wait --timeout 40m --output-format json > "$tmp/result.json" || true
status=$(plutil -extract status raw -o - "$tmp/result.json" 2>/dev/null || echo unknown)
if [ "$status" != Accepted ]; then
  echo "::error::Apple did not notarize the binary: $status"
  id=$(plutil -extract id raw -o - "$tmp/result.json" 2>/dev/null) && xcrun notarytool log "$id" "${notary[@]}" || true
  exit 1
fi
# A ticket can't be attached to a bare binary: macOS asks Apple for it, as this does.
for wait in 5 15 30 60 0; do
  if codesign --verify --strict --check-notarization -R='notarized' "$binary"; then
    echo "Signed and notarized."
    exit 0
  fi
  sleep "$wait"
done
echo "::error::Apple accepted the binary, but macOS does not see it as notarized."
exit 1
