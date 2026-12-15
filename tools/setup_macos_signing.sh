#!/bin/bash
# Sets up signed and notarized macOS releases.  Run it twice on a Mac:
#
#   setup_macos_signing.sh            the first time, writes a certificate request to upload to Apple
#   setup_macos_signing.sh            with the two files from Apple in ~/Downloads, checks them and stores them on GitHub
#
# The secrets go to the GitHub environment "macos-signing", which only master and release tags can use.
set -euo pipefail
umask 077

repo=sourcefrenchy/sslscan-pqc
environment=macos-signing
dir=$HOME/.sslscan-pqc-signing
downloads=${DOWNLOADS:-$HOME/Downloads}
openssl=/usr/bin/openssl # Its PKCS #12 files are ones that macOS can read.

fail() { echo "Error: $*" >&2; exit 1; }
newest() { # The newest of the files given; patterns without a match don't exist.
  local file best=
  for file in "$@"; do
    if [ -f "$file" ] && { [ -z "$best" ] || [ "$file" -nt "$best" ]; }; then best=$file; fi
  done
  printf '%s' "$best"
}

[ "$(uname)" = Darwin ] || fail "this needs a Mac."
command -v gh > /dev/null || fail "this needs the GitHub CLI, gh."

mkdir -p "$dir"
chmod 700 "$dir"
if [ ! -f "$dir/key.pem" ]; then
  $openssl genrsa -out "$dir/key.new" 2048 2> /dev/null
  mv "$dir/key.new" "$dir/key.pem"
fi
if [ ! -f "$dir/request.certSigningRequest" ]; then
  $openssl req -new -sha256 -key "$dir/key.pem" -subj "/CN=sslscan-pqc releases" -out "$dir/request.certSigningRequest"
fi

certificate=$(newest "$downloads"/developerID_application*.cer)
api_key=$(newest "$downloads"/AuthKey_*.p8)
if [ -z "$certificate" ] || [ -z "$api_key" ]; then
  echo "Still needed in $downloads:"
  if [ -z "$certificate" ]; then
    cat <<END

  * The certificate.  Open https://developer.apple.com/account/resources/certificates/add
    Choose "Developer ID Application" (and "G2 Sub-CA" if asked), upload this file, and download the result:
      $dir/request.certSigningRequest
END
  fi
  if [ -z "$api_key" ]; then
    cat <<END

  * The notarization key.  Open https://appstoreconnect.apple.com/access/integrations/api
    Under "Team Keys", add a key with the role "Developer", and download it (Apple allows that once).
    Copy the Issuer ID shown above the list: the next run asks for it.
END
  fi
  echo
  echo "Then run this again."
  exit 0
fi

echo "Certificate: $certificate"
$openssl x509 -inform DER -in "$certificate" -out "$dir/certificate.pem" || fail "that is not a certificate."
$openssl x509 -in "$dir/certificate.pem" -noout -subject | grep -q 'Developer ID Application: ' \
  || fail "that is not a Developer ID Application certificate."
[ "$($openssl x509 -in "$dir/certificate.pem" -noout -pubkey)" = "$($openssl rsa -in "$dir/key.pem" -pubout 2> /dev/null)" ] \
  || fail "that certificate was not made from $dir/request.certSigningRequest."
$openssl x509 -in "$dir/certificate.pem" -noout -checkend 2592000 > /dev/null || fail "that certificate expires within 30 days."

curl -fsS --proto '=https' -o "$dir/ca.cer" https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer
$openssl x509 -inform DER -in "$dir/ca.cer" -out "$dir/ca.pem"
security find-certificate -a -c "Apple Root CA" -p /System/Library/Keychains/SystemRootCertificates.keychain > "$dir/root.pem"
$openssl verify -ignore_critical -CAfile "$dir/root.pem" "$dir/ca.pem" > /dev/null || fail "Apple's G2 authority can't be verified."
$openssl verify -ignore_critical -CAfile "$dir/root.pem" -untrusted "$dir/ca.pem" "$dir/certificate.pem" > /dev/null 2>&1 \
  || fail "that certificate was not issued by Apple's Developer ID G2 authority."

key_id=$(basename "$api_key" .p8)
key_id=${key_id#AuthKey_}
[[ $key_id =~ ^[A-Z0-9]{8,20}$ ]] || fail "$api_key does not have the name that Apple gave it, AuthKey_<Key ID>.p8."
echo "Notarization key: $key_id"
read -r -p "Issuer ID: " issuer
[[ $issuer =~ ^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$ ]] || fail "that is not an Issuer ID."
xcrun notarytool history --key "$api_key" --key-id "$key_id" --issuer "$issuer" > /dev/null \
  || fail "Apple's notary service does not accept that key."

$openssl rand -hex 24 | tr -d '\n' > "$dir/password"
$openssl pkcs12 -export -inkey "$dir/key.pem" -in "$dir/certificate.pem" -certfile "$dir/ca.pem" \
  -passout "file:$dir/password" -out "$dir/certificate.p12"

echo "Storing the secrets in the environment $environment of $repo"
gh api -X PUT "repos/$repo/environments/$environment" --input - > /dev/null <<'END'
{"deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
END
policies=$(gh api "repos/$repo/environments/$environment/deployment-branch-policies" --jq '.branch_policies[] | .type + " " + .name')
for policy in "branch master" "tag 2.*-pqc*"; do
  grep -qxF "$policy" <<< "$policies" || gh api "repos/$repo/environments/$environment/deployment-branch-policies" \
    -f "type=${policy%% *}" -f "name=${policy#* }" > /dev/null
done
others=$(grep -vxF -e "branch master" -e "tag 2.*-pqc*" <<< "$policies" || true)
[ -z "$others" ] || fail "the environment $environment also allows: $others.  Remove that in the settings of the repository."
secret() { gh secret set "$1" --repo "$repo" --env "$environment"; }
base64 -i "$dir/certificate.p12" | tr -d '\n' | secret MACOS_CERTIFICATE
secret MACOS_CERTIFICATE_PASSWORD < "$dir/password"
secret NOTARY_KEY < "$api_key"
printf '%s' "$key_id" | secret NOTARY_KEY_ID
printf '%s' "$issuer" | secret NOTARY_ISSUER_ID
gh variable set MACOS_SIGNING --repo "$repo" --body true # From now on, a release that can't be signed fails.

cat <<END

Done: releases are signed and notarized from now on.

Private keys are still on this Mac.  Move them to a safe place, or delete them: GitHub has what it needs.
  $dir
  $api_key
END
