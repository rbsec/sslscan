#!/bin/bash
# Sets up the post-quantum signature of releases: makes an ML-DSA-87 key, stores the private half on GitHub and writes
# the public half to release-key.pem, to commit.  Needs OpenSSL 3.5 or later (set OPENSSL to choose one) and gh.
#
# The secret goes to the GitHub environment "release-signing", which only master and release tags can use.
set -euo pipefail
umask 077

repo=sourcefrenchy/sslscan-pqc
environment=release-signing
dir=$HOME/.sslscan-pqc-release-key
public=$(cd "$(dirname "$0")/.." && pwd)/release-key.pem
openssl=${OPENSSL:-openssl}

fail() { echo "Error: $*" >&2; exit 1; }

command -v gh > /dev/null || fail "this needs the GitHub CLI, gh."
"$openssl" list -signature-algorithms 2> /dev/null | grep -q 'ML-DSA-87' \
  || fail "$openssl has no ML-DSA-87.  Set OPENSSL to the openssl of version 3.5 or later."

mkdir -p "$dir"
chmod 700 "$dir"
if [ ! -f "$dir/key.pem" ]; then
  [ ! -e "$public" ] || fail "$public exists, but not its private key, $dir/key.pem.  Restore that, or remove both to start anew."
  "$openssl" genpkey -algorithm ML-DSA-87 -out "$dir/key.new"
  mv "$dir/key.new" "$dir/key.pem"
fi
"$openssl" pkey -in "$dir/key.pem" -pubout -out "$dir/public.pem"
if [ -e "$public" ]; then
  cmp -s "$dir/public.pem" "$public" || fail "$public belongs to another key than $dir/key.pem."
fi

# Try the pair before anything depends on it.
echo "sslscan-pqc" > "$dir/test"
"$openssl" pkeyutl -sign -rawin -inkey "$dir/key.pem" -in "$dir/test" -out "$dir/test.sig"
"$openssl" pkeyutl -verify -rawin -pubin -inkey "$dir/public.pem" -in "$dir/test" -sigfile "$dir/test.sig" > /dev/null \
  || fail "the key does not work."
rm -f "$dir/test" "$dir/test.sig"

echo "Storing the key in the environment $environment of $repo"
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
gh secret set RELEASE_KEY --repo "$repo" --env "$environment" < "$dir/key.pem"

install -m 644 "$dir/public.pem" "$public"
cat <<END

Done.  Now:
  1. Save a copy of the private key in a safe place, then delete it from this computer:
       $dir/key.pem
  2. Commit the public key.  From then on, a release that can't be signed with it fails:
       $public
END
