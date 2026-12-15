#!/usr/bin/env bash
# Scans local `openssl s_server` instances and checks the post-quantum verdicts.
# Needs python3, and the openssl 3.5+ command line tool; set OPENSSL to choose which one.
set -u
cd "$(dirname "$0")/.." || exit 1
SSLSCAN=${SSLSCAN:-$PWD/sslscan}
OPENSSL=${OPENSSL:-openssl}
PORT=${PORT:-14480}
DIR=$(mktemp -d "${TMPDIR:-/tmp}/pqctest.XXXXXX")
SERVER=
EXTRA=
failures=0
cleanup() { kill $SERVER $EXTRA 2>/dev/null; rm -rf "$DIR"; }
trap cleanup EXIT

# pki <name> <CA key args> <intermediate key args> <leaf key args>
pki() {
  local n=$DIR/$1
  # Extensions as required by RFC 8603 and draft-jenkins-cnsa2-pkix-profile.
  printf '%s\n' basicConstraints=critical,CA:TRUE keyUsage=critical,keyCertSign,cRLSign subjectKeyIdentifier=hash authorityKeyIdentifier=keyid > "$DIR/ca.ext"
  printf '%s\n' subjectAltName=DNS:localhost "keyUsage=critical,${LEAF_USAGE:-digitalSignature}" extendedKeyUsage=serverAuth \
    authorityKeyIdentifier=keyid crlDistributionPoints=URI:http://localhost/crl > "$DIR/leaf.ext"
  {
    $OPENSSL genpkey $2 -out "$n-root.key"
    $OPENSSL req -x509 -new -key "$n-root.key" -sha384 -subj "/CN=$1 root" -addext keyUsage=critical,keyCertSign,cRLSign -days 30 -out "$n-root.crt"
    $OPENSSL genpkey $3 -out "$n-int.key"
    $OPENSSL req -new -key "$n-int.key" -subj "/CN=$1 <int> & co" |
      $OPENSSL x509 -req -sha384 -CA "$n-root.crt" -CAkey "$n-root.key" -days 30 -extfile "$DIR/ca.ext" -out "$n-int.crt"
    $OPENSSL genpkey $4 -out "$n.key"
    $OPENSSL req -new -key "$n.key" -subj "/CN=localhost" |
      $OPENSSL x509 -req -sha384 -CA "$n-int.crt" -CAkey "$n-int.key" -days 30 -extfile "$DIR/leaf.ext" -out "$n.crt"
  } >/dev/null 2>"$DIR/err" || { cat "$DIR/err"; echo "could not create the $1 test certificates"; exit 1; }
}

# scan <name> <trusted root or none> <s_server args...>; set ARGS for more sslscan options
scan() {
  NAME=$1; local root=$2; shift 2
  PORT=$((PORT + 1))
  $OPENSSL s_server -accept "$PORT" -quiet "$@" >/dev/null 2>"$DIR/server.log" &
  SERVER=$!
  for _ in $(seq 50); do $OPENSSL s_client -connect "localhost:$PORT" </dev/null 2>&1 | grep -q '^CONNECTED' && break; sleep 0.1; done
  run "$root" ${ARGS:-} "localhost:$PORT"
  kill "$SERVER" 2>/dev/null; wait "$SERVER" 2>/dev/null; SERVER=
}

# run <trusted root or none> [sslscan options...] <target>
run() {
  local root=$1; shift
  SSL_CERT_DIR=$DIR/none SSL_CERT_FILE=$root "$SSLSCAN" --pqc --no-colour --xml="$DIR/out.xml" "$@" > "$DIR/out.txt" 2>&1
  STATUS=$?
  if command -v xmllint >/dev/null && ! xmllint --noout "$DIR/out.xml"; then
    echo "FAILED $NAME: XML is not well-formed"; failures=$((failures + 1))
  fi
}

# scan_faulty <name> <fault> <s_server args...>: the same through tests/faulty_proxy.py
scan_faulty() {
  NAME=$1; local fault=$2; shift 2
  PORT=$((PORT + 2))
  $OPENSSL s_server -accept "$((PORT - 1))" -quiet "$@" >/dev/null 2>"$DIR/server.log" &
  SERVER=$!
  for _ in $(seq 50); do $OPENSSL s_client -connect "localhost:$((PORT - 1))" </dev/null 2>&1 | grep -q '^CONNECTED' && break; sleep 0.1; done
  python3 tests/faulty_proxy.py "$PORT" "$((PORT - 1))" $fault > "$DIR/count" &
  EXTRA=$!
  sleep 0.5
  run "$DIR/p384-root.crt" --sni-name=localhost --timeout=1 "127.0.0.1:$PORT"
  kill $SERVER $EXTRA 2>/dev/null; wait $SERVER $EXTRA 2>/dev/null; SERVER=; EXTRA=
}

expect() {
  for want in "$@"; do
    if ! grep -qF -- "$want" "$DIR/out.xml"; then
      echo "FAILED $NAME: expected $want"; sed 's/^/    /' "$DIR/out.txt"; failures=$((failures + 1))
    fi
  done
}

expect_exit() {
  if [ "$STATUS" != "$1" ]; then
    echo "FAILED $NAME: exit code $STATUS, expected $1"; sed 's/^/    /' "$DIR/out.txt"; failures=$((failures + 1))
  fi
}

refuse() {
  for bad in "$@"; do
    if grep -qF -- "$bad" "$DIR/out.xml"; then
      echo "FAILED $NAME: did not expect $bad"; sed 's/^/    /' "$DIR/out.txt"; failures=$((failures + 1))
    fi
  done
}

P256="-algorithm EC -pkeyopt ec_paramgen_curve:P-256"
P384="-algorithm EC -pkeyopt ec_paramgen_curve:P-384"
RSA3072="-algorithm RSA -pkeyopt rsa_keygen_bits:3072"
MLDSA87="-algorithm ML-DSA-87"
pki p384 "$P384" "$P384" "$P384"
pki p521 "$P384" "$P384" "-algorithm EC -pkeyopt ec_paramgen_curve:P-521"
LEAF_USAGE=digitalSignature,keyAgreement pki usage "$P384" "$P384" "$P384"
pki p256int "$P384" "$P256" "$P384"
pki rsa "$RSA3072" "$RSA3072" "$RSA3072"
pki ed25519 "$P384" "$P384" "-algorithm ED25519"
pki mldsa "$MLDSA87" "$MLDSA87" "$MLDSA87"
chain() { echo "-cert $DIR/$1.crt -key $DIR/$1.key -cert_chain $DIR/$1-int.crt"; }

scan "hybrid, P-384 chain" "$DIR/p384-root.crt" $(chain p384)
expect 'verdict="key-exchange-ready" browser-group="X25519MLKEM768"' 'id="ncsc-pq-tls13" met="yes"' \
  'id="chrome-2027-03-15" met="yes"' 'id="cnsa-2.0" met="no"' \
  'id="nist-key-establishment" met="yes"' 'id="nist-signatures" met="no"' \
  'id="cnsa-1.0" met="no" missing="P-384 or DH-3072 key exchange preferred on TLSv1.3"' # OpenSSL's default groups put X25519 ahead of P-384.

CNSA1="-groups X25519MLKEM768:P-384:X25519"
scan "P-384 preferred" "$DIR/p384-root.crt" $(chain p384) $CNSA1
expect 'verdict="key-exchange-ready" browser-group="X25519MLKEM768"' 'id="cnsa-1.0" met="yes"'

scan "P-256 intermediate" "$DIR/p256int-root.crt" $(chain p256int)
expect 'verdict="action-required"' 'id="p256-ca" severity="fail"' 'id="chrome-2027-03-15" met="no"' 'p256int &lt;int&gt; &amp; co'

scan "P-256 intermediate, private CA" "$DIR/none" $(chain p256int)
expect 'id="p256-ca" severity="warn"' 'id="chrome-2027-03-15" met="unknown"'

scan "classical groups only" "$DIR/p384-root.crt" $(chain p384) -groups X25519:P-256:P-384
expect 'verdict="not-ready" browser-group="x25519"' 'id="pq-key-exchange" severity="fail"'

scan "TLSv1.2 only" "$DIR/p384-root.crt" $(chain p384) -tls1_2
expect 'verdict="not-ready"' 'id="tls13" severity="fail"' 'id="chrome-2027-03-15" met="yes"' 'id="cnsa-1.0" met="yes"'

scan "TLSv1.2 with DH-3072" "$DIR/rsa-root.crt" $(chain rsa) -tls1_2 -cipher DHE-RSA-AES256-GCM-SHA384
expect 'id="cnsa-1.0" met="yes"'

scan "TLSv1.2 with RSA key transport" "$DIR/rsa-root.crt" $(chain rsa) -tls1_2 -cipher AES256-GCM-SHA384
expect 'id="cnsa-1.0" met="yes"'

scan "TLSv1.2 with AES-128" "$DIR/rsa-root.crt" $(chain rsa) -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256
expect 'id="cnsa-1.0" met="no" missing="AES-256-GCM preferred on TLSv1.2"'

scan "TLSv1.3 with DH-3072" "$DIR/rsa-root.crt" $(chain rsa) -tls1_3 -groups ffdhe3072
expect 'name="ffdhe3072" kind="classical"' 'id="cnsa-1.0" met="yes"'

scan "prefers x25519 to P-384" "$DIR/p384-root.crt" $(chain p384) -tls1_3 -serverpref -groups X25519/P-384
expect 'id="cnsa-1.0" met="no" missing="P-384 or DH-3072 key exchange preferred on TLSv1.3"' 'id="weak-groups" severity="warn"' 'id="nist-unapproved" severity="info"'

scan "strong groups only" "$DIR/p384-root.crt" $(chain p384) -tls1_3 -groups X25519MLKEM768:P-384 -ciphersuites TLS_AES_256_GCM_SHA384
expect 'id="cnsa-1.0" met="yes"'
refuse 'id="weak-groups"' 'id="nist-unapproved"'

scan "P-521 server key" "$DIR/p521-root.crt" $(chain p521) $CNSA1
expect 'id="cnsa-1.0" met="no"' 'P-384 or RSA-3072 server key'
refuse 'id="leaf-key"'

scan "key usage outside the CNSA profile" "$DIR/usage-root.crt" $(chain usage) $CNSA1
expect 'id="cnsa-1.0" met="no" missing="certificate key usage as in the CNSA profile"'

scan "early data" "$DIR/p384-root.crt" $(chain p384) $CNSA1 -early_data
expect 'id="cnsa-1.0" met="no" missing="early data (0-RTT) disabled"'

scan "CNSA 2.0 server, root not seen" "$DIR/none" $(chain mldsa) -tls1_3 -groups MLKEM1024
expect 'id="cnsa-2.0" met="unknown" missing="the root CA was not seen"'

scan "CNSA 2.0 available but not preferred" "$DIR/mldsa-root.crt" $(chain mldsa) -tls1_3 -serverpref -groups X25519MLKEM768/MLKEM1024
expect 'id="cnsa-2.0" met="no" missing="ML-KEM-1024 preferred"'

scan "CNSA 2.0 preferred, others accepted" "$DIR/mldsa-root.crt" $(chain mldsa) -tls1_3 -serverpref -groups MLKEM1024/X25519MLKEM768
expect 'id="cnsa-2.0" met="yes"' 'id="cnsa2-only" severity="info"'

scan "CNSA 2.0 server" "$DIR/mldsa-root.crt" $(chain mldsa) -tls1_3 -groups MLKEM1024 -ciphersuites TLS_AES_256_GCM_SHA384
expect 'version="1.3" enabled="1"' 'verdict="post-quantum"' 'id="cnsa-2.0" met="yes"' 'id="asd-ism-2030" met="yes"' 'id="nist-signatures" met="yes"' 'name="MLKEM1024" kind="pure"'

# The same trusted ML-DSA chain, but for another name: it proves nothing about this one.
ARGS="--sni-name=other.example" scan "post-quantum chain for another name" "$DIR/mldsa-root.crt" $(chain mldsa) -tls1_3 -groups MLKEM1024 -ciphersuites TLS_AES_256_GCM_SHA384
expect 'verify-error="the certificate is not for other.example"' 'id="chain-invalid" severity="warn"'
refuse 'verdict="post-quantum"'

# The same key and name as the real root, but expired: the chain must still reach it.
$OPENSSL req -x509 -new -key "$DIR/mldsa-root.key" -subj "/CN=mldsa root" -addext keyUsage=critical,keyCertSign,cRLSign \
  -not_before 20200101000000Z -not_after 20210101000000Z -out "$DIR/mldsa-expired-root.crt" 2>/dev/null
scan "expired root" "$DIR/mldsa-expired-root.crt" $(chain mldsa) -tls1_3 -groups MLKEM1024 -ciphersuites TLS_AES_256_GCM_SHA384
expect 'id="chain-invalid" severity="warn"' 'certificate has expired' 'id="cnsa-2.0" met="yes"'
refuse 'the root CA was not seen' 'id="p256-ca" severity="warn"'

scan "ML-DSA certificate only" "$DIR/mldsa-root.crt" $(chain mldsa)
expect 'id="pq-auth-only" severity="warn"'
refuse 'id="pq-key-exchange"'

# OpenSSL can't use a composite key yet: the server only sends it, at security level 0 so that it accepts it.
cat "$DIR/mldsa-int.crt" tests/composite-mldsa65-p384.pem > "$DIR/composite-chain.crt"
scan "composite ML-DSA certificate in the chain" "$DIR/none" -cert "$DIR/mldsa.crt" -key "$DIR/mldsa.key" -cert_chain "$DIR/composite-chain.crt" -cipher DEFAULT@SECLEVEL=0
expect 'MLDSA65-ECDSA-P384-SHA512'

scan "hybrid in a tuple of its own" "$DIR/p384-root.crt" $(chain p384) -groups 'X25519MLKEM768/X25519:P-256'
refuse 'id="hrr-upgrade"'

scan "hybrid and X25519 in one tuple" "$DIR/p384-root.crt" $(chain p384) -groups 'X25519MLKEM768:X25519:P-256'
expect 'id="hrr-upgrade" severity="info"'

ARGS=--fail-on=not-ready,fail,pq-key-exchange scan "--fail-on, condition not met" "$DIR/p384-root.crt" $(chain p384)
expect_exit 0
ARGS=--fail-on=not-ready,cnsa-2.0 scan "--fail-on, guidance not met" "$DIR/p384-root.crt" $(chain p384)
expect_exit 3
expect 'id="cnsa-2.0" met="no"'
if ! grep -qF -- '--fail-on: localhost:' "$DIR/out.txt" || ! grep -qF 'cnsa-2.0 not met' "$DIR/out.txt"; then
  echo "FAILED $NAME: no reason given"; failures=$((failures + 1))
fi

scan "two certificates" "$DIR/p384-root.crt" $(chain p384) -dcert "$DIR/mldsa.crt" -dkey "$DIR/mldsa.key" -dcert_chain "$DIR/mldsa-int.crt"
expect 'client="browsers" trusted="1"' 'client="ML-DSA clients"'

scan "P-256 only in the alternate chain" "$DIR/rsa-root.crt" $(chain rsa) -dcert "$DIR/p256int.crt" -dkey "$DIR/p256int.key" -dcert_chain "$DIR/p256int-int.crt"
expect 'client="ECDSA-only clients"' 'id="p256-ca" severity="pass"' 'id="p256-ca-alternate" severity="warn"'

scan "broken ciphers and RSA key transport" "$DIR/rsa-root.crt" $(chain rsa) -cipher NULL-SHA256:AES256-SHA256@SECLEVEL=0
expect 'id="broken-ciphers" severity="fail"' 'TLS_RSA_WITH_NULL_SHA256' 'id="obsolete-key-exchange" severity="warn"'

scan "modern TLSv1.2 only" "$DIR/rsa-root.crt" $(chain rsa) -cipher ECDHE+AESGCM
refuse 'id="broken-ciphers"' 'id="obsolete-key-exchange"' 'id="incomplete"' 'id="browser-offer-fails"' 'id="extended-master-secret"'

scan "TLSv1.2 with P-384" "$DIR/rsa-root.crt" $(chain rsa) -tls1_2 -groups P-384
expect 'id="tls12-p384" severity="pass"'
refuse 'id="weak-groups"'

scan "TLSv1.2 with P-256 and no Extended Master Secret" "$DIR/rsa-root.crt" $(chain rsa) -tls1_2 -groups P-256 -no_ems
expect 'id="tls12-p384" severity="warn"' 'id="extended-master-secret" severity="warn"' 'secp256r1 (TLSv1.2)'

scan "ML-KEM-512 only" "$DIR/p384-root.crt" $(chain p384) -tls1_3 -groups MLKEM512
expect 'version="1.3" enabled="1"' 'name="MLKEM512" kind="pure"' 'id="ncsc-pq-tls13" met="no"' 'client="browsers"'

scan "a group the scanner doesn't offer" "$DIR/p384-root.crt" $(chain p384) -tls1_3 -groups brainpoolP384r1tls13
expect 'verdict="inconclusive"' 'id="nothing-negotiated" severity="warn"' 'id="ncsc-pq-tls13" met="unknown"'

scan "pure ML-KEM only" "$DIR/p384-root.crt" $(chain p384) -groups MLKEM1024:P-384
expect 'id="eu-acm-3.0" met="no" missing="a hybrid ML-KEM group"' 'id="nist-key-establishment" met="yes"'

scan_faulty "working proxy" none $(chain p384)
expect 'verdict="key-exchange-ready"' 'id="eu-acm-3.0" met="yes"'
refuse 'id="incomplete"' 'id="browser-offer-fails"'
[ -n "${SHOW_COUNT:-}" ] && echo "connections per scan: $(cat "$DIR/count")"

scan_faulty "big first messages are dropped" "drop-big 1200" $(chain p384)
expect 'verdict="not-ready"' 'id="browser-offer-fails" severity="fail"'
refuse 'id="incomplete"'

scan_faulty "the same on a TLSv1.2 server" "drop-big 1200" $(chain p384) -tls1_2
expect 'verdict="not-ready"' 'id="browser-offer-fails" severity="fail"' 'id="tls13" severity="fail"'

# The certificate arrives, but the server's signature is wrong: a server could send anyone's chain this way.
scan_faulty "certificate without the key" bad-signature $(chain p384) -tls1_2
refuse '<pqc-chain' 'trusted="1"'

# A server that requires a client certificate: its chain still counts once it has signed the key exchange...
scan "client certificate required" "$DIR/rsa-root.crt" $(chain rsa) -Verify 1 -tls1_2
expect '<pqc-chain client="browsers" trusted="1">'
# ...but not with RSA key exchange, where it never signs anything.
scan "client certificate required, RSA key exchange" "$DIR/rsa-root.crt" $(chain rsa) -Verify 1 -tls1_2 -cipher AES256-GCM-SHA384
refuse '<pqc-chain'

# Post-quantum works here, but the server cuts the scanner off before it can tell.
scan_faulty "connection limit" "limit 8" $(chain p384)
expect 'verdict="inconclusive"' 'id="incomplete" severity="warn"' 'id="ncsc-pq-tls13" met="unknown"'
refuse 'id="pq-key-exchange"' 'id="tls13" severity="fail"'

scan_faulty "server goes silent" "silent 20" $(chain p384)
expect 'browser-group="X25519MLKEM768"' 'id="incomplete" severity="warn"'
refuse 'verdict="not-ready"'

scan_faulty "refuses by hanging up" hang-up $(chain p384) -groups X25519:P-384
expect 'verdict="not-ready"' 'id="pq-key-exchange" severity="fail"'
refuse 'id="incomplete"' 'id="browser-offer-fails"'

scan "ServerHello split over several records" "$DIR/p384-root.crt" $(chain p384) -max_send_frag 512 -groups X25519MLKEM768:SecP384r1MLKEM1024:P-384
expect 'verdict="key-exchange-ready" browser-group="X25519MLKEM768"' 'name="SecP384r1MLKEM1024" kind="hybrid"'
refuse 'id="browser-offer-fails"'

# Three full connections come before it: the checks for TLSv1.0 and TLSv1.1, and the HTTP request.
scan_faulty "one lost certificate is fetched again" "drop-full 4" $(chain p384)
expect 'verdict="key-exchange-ready"' 'client="browsers"'
refuse 'id="incomplete"'

scan_faulty "certificates can't be fetched" "drop-full 0" $(chain p384)
expect 'verdict="inconclusive" browser-group="X25519MLKEM768"' 'id="incomplete" severity="warn"' 'id="ncsc-pq-tls13" met="yes"' 'id="nist-signatures" met="unknown"'

# Another chain must not be taken for the one that browsers get.
scan_faulty "the browser's certificate is lost" "drop-full 5" $(chain rsa) -dcert "$DIR/p256int.crt" -dkey "$DIR/p256int.key" -dcert_chain "$DIR/p256int-int.crt"
expect 'verdict="inconclusive"' 'id="chrome-2027-03-15" met="unknown"' 'id="p256-ca-alternate" severity="warn"'

scan_faulty "answers with a cipher that wasn't offered" wrong-cipher $(chain rsa) -cipher ECDHE+AESGCM
refuse 'id="broken-ciphers"' 'id="obsolete-key-exchange"'

scan "Ed25519 certificate only" "$DIR/ed25519-root.crt" $(chain ed25519)
expect 'client="EdDSA and RSA-PSS clients" trusted="1"' 'id="nist-signatures" met="no"' 'id="cnsa-1.0" met="no"' 'id="pq-key-exchange" severity="warn"'
refuse 'id="certificate"'

scan "post-quantum certificates only, P-384 accepted" "$DIR/mldsa-root.crt" $(chain mldsa) -tls1_3 -groups MLKEM1024:P-384
expect 'verdict="post-quantum" browser-group="none"' 'id="pq-key-exchange" severity="info"'

# The same name and port, but a different server on IPv4 and IPv6.
NAME="addresses differ"
PORT=$((PORT + 1))
$OPENSSL s_server -4 -accept "127.0.0.1:$PORT" -quiet $(chain p384) >/dev/null 2>&1 & SERVER=$!
$OPENSSL s_server -6 -accept "[::1]:$PORT" -quiet $(chain p384) -groups X25519:P-384 >/dev/null 2>&1 & EXTRA=$!
sleep 1
run "$DIR/p384-root.crt" "localhost:$PORT"
expect 'id="mixed-addresses" severity="fail"' 'ip="127.0.0.1" answered="1" group="X25519MLKEM768"' 'ip="::1" answered="1" group="x25519"'
kill $SERVER $EXTRA 2>/dev/null; wait $SERVER $EXTRA 2>/dev/null; SERVER=; EXTRA=

NAME="HTTP headers"
PORT=$((PORT + 1))
python3 tests/http_server.py "$PORT" "$DIR/p384.crt" "$DIR/p384.key" 'cloudflare <"&>' & SERVER=$!
sleep 1
run "$DIR/p384-root.crt" --sni-name=localhost "127.0.0.1:$PORT"
expect 'id="platform" severity="info"' 'server="cloudflare &lt;&quot;&amp;&gt;"'
kill $SERVER 2>/dev/null; wait $SERVER 2>/dev/null; SERVER=

NAME="endless HTTP reply"
PORT=$((PORT + 1))
python3 tests/http_server.py "$PORT" "$DIR/p384.crt" "$DIR/p384.key" x slow & SERVER=$!
sleep 1
start=$SECONDS
run "$DIR/p384-root.crt" --sni-name=localhost "127.0.0.1:$PORT" & EXTRA=$!
while kill -0 $EXTRA 2>/dev/null && [ $((SECONDS - start)) -lt 60 ]; do sleep 1; done
if kill -0 $EXTRA 2>/dev/null; then echo "FAILED $NAME: still running after 60 seconds"; failures=$((failures + 1)); pkill -P $EXTRA; fi
kill $SERVER 2>/dev/null; wait $SERVER $EXTRA 2>/dev/null; SERVER=; EXTRA=

# ssh_scan <name> <banner> <kex> <host keys> <mode> [sslscan options...]: --ssh against tests/ssh_server.py
ssh_scan() {
  NAME=$1; local banner=$2 kex=$3 keys=$4 mode=$5; shift 5
  PORT=$((PORT + 1))
  python3 tests/ssh_server.py "$PORT" "$banner" "$kex" "$keys" "$mode" & SERVER=$!
  for _ in $(seq 50); do python3 -c "import socket,sys; socket.create_connection(('127.0.0.1', $PORT), 1)" 2>/dev/null && break; sleep 0.1; done
  run "$DIR/none" --ssh "$@" "127.0.0.1:$PORT"
  kill $SERVER 2>/dev/null; wait $SERVER 2>/dev/null; SERVER=
}

ssh_scan "SSH, classical only, old OpenSSH" "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3" "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha1" "ssh-ed25519,ssh-rsa" normal
expect '<ssh verdict="not-ready" banner="SSH-2.0-OpenSSH_8.9p1 Ubuntu-3">' 'id="ssh-pq-key-exchange" severity="fail"' 'id="ssh-software" severity="info"' \
  'id="ssh-weak-key-exchange" severity="warn"' 'id="ssh-weak-host-key" severity="warn"' '<ssh-kex name="diffie-hellman-group14-sha1" kind="weak" />'
expect_exit 0

ssh_scan "SSH, ML-KEM" "SSH-2.0-OpenSSH_10.0" "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com" "ssh-ed25519" preamble --fail-on=not-ready,fail
expect '<ssh verdict="key-exchange-ready"' 'id="ssh-pq-key-exchange" severity="warn"' 'id="ssh-classical-fallback" severity="info"' '<ssh-kex name="mlkem768x25519-sha256" kind="mlkem" />' \
  '<ssh-kex-proof kex="mlkem768x25519-sha256" result="unverified" />'
refuse 'ext-info-s' 'id="ssh-software"' 'id="ssh-pq-kex-unproven"'
expect_exit 0

ssh_scan "SSH, ML-DSA host key" "SSH-2.0-test" "mlkem1024nistp384-sha384" "ssh-mldsa-87" normal
expect '<ssh verdict="post-quantum"' 'id="ssh-pq-host-key" severity="pass"'
refuse 'id="ssh-classical-fallback"'

ssh_scan "SSH, --fail-on" "SSH-2.0-OpenSSH_9.6" "sntrup761x25519-sha512@openssh.com,curve25519-sha256" "ssh-ed25519" normal --fail-on=warn
expect 'id="ssh-pq-key-exchange" severity="warn"'
expect_exit 3

for mode in no-kexinit huge-packet ssh1; do
  ssh_scan "SSH, broken server ($mode)" "SSH-2.0-test" "curve25519-sha256" "ssh-ed25519" $mode --fail-on=inconclusive
  expect '<ssh verdict="inconclusive"'
  expect_exit 3
done

# Names and banners come from the server; the XML must stay well-formed (run() checks it with xmllint).
ssh_scan "SSH, markup in names" 'SSH-2.0-x]]></error><evil a="1">' 'mlkem768x25519-sha256,<evil>&"x"' 'ssh-ed25519' normal
expect 'name="&lt;evil&gt;&amp;&quot;x&quot;"' 'banner="SSH-2.0-x]]&gt;&lt;/error&gt;&lt;evil a=&quot;1&quot;&gt;"'
refuse '<evil'
ssh_scan "SSH, markup in a banner without KEXINIT" 'SSH-2.0-x]]></error><evil>' 'curve25519-sha256' 'ssh-ed25519' no-kexinit
expect '<ssh verdict="inconclusive" banner="SSH-2.0-x]]&gt;&lt;/error&gt;&lt;evil&gt;" />'
refuse '<evil'

# Complete key exchanges with tests/ssh_server.py: every RFC 10042 hybrid, NIST points sent compressed, and a server
# whose hybrid exchanges can't complete while classical ones (X25519, P-256 or P-384) still do.
if python3 -c 'from cryptography.hazmat.primitives.asymmetric import mlkem; mlkem.MLKEM1024PrivateKey.generate()' 2>/dev/null; then
  ssh_scan "SSH, every RFC 10042 key exchange proven" "SSH-2.0-test" "mlkem768x25519-sha256,mlkem768nistp256-sha256,mlkem1024nistp384-sha384,curve25519-sha256" "ssh-ed25519" kex
  expect '<ssh-kex-proof kex="mlkem768x25519-sha256" result="proven" host-key="ssh-ed25519" />' \
    '<ssh-kex-proof kex="mlkem768nistp256-sha256" result="proven" host-key="ssh-ed25519" />' \
    '<ssh-kex-proof kex="mlkem1024nistp384-sha384" result="proven" host-key="ssh-ed25519" />' \
    'id="ssh-pq-key-exchange" severity="pass"' '<ssh verdict="key-exchange-ready"'
  refuse 'id="ssh-pq-kex-unproven"'
  ssh_scan "SSH, compressed NIST points" "SSH-2.0-test" "mlkem1024nistp384-sha384,mlkem768nistp256-sha256" "ssh-ed25519" kex-compressed
  expect '<ssh-kex-proof kex="mlkem1024nistp384-sha384" result="proven" host-key="ssh-ed25519" />' \
    '<ssh-kex-proof kex="mlkem768nistp256-sha256" result="proven" host-key="ssh-ed25519" />'
  for control in curve25519-sha256 ecdh-sha2-nistp256 ecdh-sha2-nistp384; do
    ssh_scan "SSH, broken hybrids, $control completes" "SSH-2.0-test" "mlkem768nistp256-sha256,mlkem1024nistp384-sha384,$control" "ssh-ed25519" kex-bad
    expect '<ssh-kex-proof kex="mlkem768nistp256-sha256" result="failed" error="the host key'"'"'s signature doesn'"'"'t match the exchange" />' \
      '<ssh-kex-proof kex="mlkem1024nistp384-sha384" result="failed"' 'id="ssh-pq-kex-unproven" severity="fail"' \
      'id="ssh-pq-key-exchange" severity="fail"' '<ssh verdict="not-ready"'
  done
  ssh_scan "SSH, broken hybrid, nothing to compare with" "SSH-2.0-test" "mlkem1024nistp384-sha384" "ssh-ed25519" kex-bad
  expect '<ssh-kex-proof kex="mlkem1024nistp384-sha384" result="unverified" />' 'id="ssh-pq-key-exchange" severity="warn"'
  refuse 'id="ssh-pq-kex-unproven"'
else
  echo "test_pqc_scan: the Python cryptography package has no ML-KEM-1024, skipping the SSH key exchange tests"
fi

# The ML-DSA-44 and Ed25519 composite host key (OpenSSH 10.4 and later): its signature over a complete key exchange,
# with or without a classical host key next to it, and with either half of the signature changed by a proxy.
if python3 -c 'from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem; mldsa.MLDSA44PrivateKey.generate().sign(b"m", b"c")' 2>/dev/null; then
  for case in "both - proven" "pq - proven" "both mldsa failed" "both ed25519 failed" "both - proven @openssh.com" "both mldsa failed @openssh.com"; do
    set -- $case
    pq="ssh-mldsa44-ed25519${4:-}"; keys=$pq; [ "$1" = both ] && keys="$keys,ssh-ed25519"
    NAME="SSH, ML-DSA host key $3 ($1, $2, $pq)"
    PORT=$((PORT + 2))
    python3 tests/ssh_server.py "$((PORT - 1))" "SSH-2.0-test" "mlkem768x25519-sha256,curve25519-sha256" "$keys" kex & SERVER=$!
    target=$((PORT - 1))
    if [ "$2" != - ]; then python3 tests/ssh_tamper_proxy.py "$PORT" "$((PORT - 1))" "$2" & EXTRA=$!; target=$PORT; fi
    for _ in $(seq 50); do python3 -c "import socket; socket.create_connection(('127.0.0.1', $target), 1)" 2>/dev/null && break; sleep 0.1; done
    run "$DIR/none" --ssh "127.0.0.1:$target"
    if [ "$3" = proven ]; then
      expect '<ssh-host-key-proof host-key="'"$pq"'" result="proven" />' '<ssh-host-key name="'"$pq"'" kind="pq" />' \
        'id="ssh-pq-host-key" severity="pass"' '<ssh verdict="post-quantum"'
      refuse 'id="ssh-pq-host-key-unproven"'
    else
      expect '<ssh-host-key-proof host-key="'"$pq"'" result="failed" error="the host key'"'"'s signature doesn'"'"'t match the exchange" />' \
        'id="ssh-pq-host-key-unproven" severity="fail"' 'id="ssh-pq-host-key" severity="info"' '<ssh verdict="key-exchange-ready"'
    fi
    kill $SERVER $EXTRA 2>/dev/null; wait $SERVER $EXTRA 2>/dev/null; SERVER=; EXTRA=
  done
else
  echo "test_pqc_scan: the Python cryptography package has no ML-DSA, skipping the SSH ML-DSA host key tests"
fi

NAME="SSH, not an SSH server"
PORT=$((PORT + 1))
$OPENSSL s_server -accept "$PORT" -quiet $(chain p384) >/dev/null 2>&1 & SERVER=$!
for _ in $(seq 50); do $OPENSSL s_client -connect "localhost:$PORT" </dev/null 2>&1 | grep -q '^CONNECTED' && break; sleep 0.1; done
run "$DIR/none" --ssh "localhost:$PORT"
expect '<ssh verdict="inconclusive"'
kill $SERVER 2>/dev/null; wait $SERVER 2>/dev/null; SERVER=

# A real OpenSSH server, if there is one.  It runs without root, and only gets as far as key exchange.
SSHD=$(command -v sshd || ls /usr/sbin/sshd 2>/dev/null)
if [ -n "$SSHD" ] && command -v ssh-keygen >/dev/null; then
  ssh-keygen -q -t ed25519 -N '' -f "$DIR/ssh_host_key"
  for kex in default curve25519-sha256; do
    NAME="real sshd, KexAlgorithms $kex"
    PORT=$((PORT + 1))
    extra=(); [ "$kex" != default ] && extra=(-o "KexAlgorithms=$kex")
    "$SSHD" -D -e -f /dev/null -p "$PORT" -h "$DIR/ssh_host_key" -o PidFile=none -o ListenAddress=127.0.0.1 "${extra[@]}" 2>"$DIR/sshd.log" & SERVER=$!
    for _ in $(seq 50); do python3 -c "import socket; socket.create_connection(('127.0.0.1', $PORT), 1)" 2>/dev/null && break; sleep 0.1; done
    run "$DIR/none" --ssh "127.0.0.1:$PORT"
    if [ "$kex" = default ]; then
      expect '<ssh-host-key name="ssh-ed25519" kind="classical" />'
      if grep -q 'OpenSSH_\(9\.9\|[1-9][0-9]\)' "$DIR/out.xml"; then
        expect 'kind="mlkem"' '<ssh verdict="key-exchange-ready"' '<ssh-kex-proof kex="mlkem768x25519-sha256" result="proven" host-key="ssh-ed25519" />'
      fi
    else
      expect '<ssh verdict="not-ready"' 'id="ssh-pq-key-exchange" severity="fail"'
    fi
    kill $SERVER 2>/dev/null; wait $SERVER 2>/dev/null; SERVER=
  done

  # Every host key type signs the exchange; and a server whose ML-KEM exchange can't complete (a proxy changes the
  # ciphertext) fails, while curve25519-sha256 still completes.
  if "$SSHD" -G -f /dev/null -h "$DIR/ssh_host_key" 2>/dev/null | grep -qi '^kexalgorithms.*mlkem768x25519-sha256'; then
    for type in "ecdsa -b 384" "rsa -b 3072"; do
      ssh-keygen -q -t $type -N '' -f "$DIR/ssh_host_${type%% *}"
    done
    for case in "ecdsa ecdsa-sha2-nistp384 proven" "rsa rsa-sha2-512 proven" "ed25519 - failed"; do
      set -- $case
      key="$DIR/ssh_host_$1"; [ "$1" = ed25519 ] && key="$DIR/ssh_host_key"
      NAME="real sshd, mlkem768x25519-sha256 $3 ($1)"
      PORT=$((PORT + 2))
      "$SSHD" -D -e -f /dev/null -p "$((PORT - 1))" -h "$key" -o PidFile=none -o ListenAddress=127.0.0.1 \
        -o KexAlgorithms=mlkem768x25519-sha256,curve25519-sha256 2>"$DIR/sshd.log" & SERVER=$!
      target=$((PORT - 1))
      if [ "$3" = failed ]; then python3 tests/ssh_tamper_proxy.py "$PORT" "$((PORT - 1))" & EXTRA=$!; target=$PORT; fi
      for _ in $(seq 50); do python3 -c "import socket; socket.create_connection(('127.0.0.1', $target), 1)" 2>/dev/null && break; sleep 0.1; done
      run "$DIR/none" --ssh "127.0.0.1:$target"
      if [ "$3" = proven ]; then
        expect "<ssh-kex-proof kex=\"mlkem768x25519-sha256\" result=\"proven\" host-key=\"$2\" />" '<ssh verdict="key-exchange-ready"'
      else
        expect '<ssh-kex-proof kex="mlkem768x25519-sha256" result="failed" error="the host key'"'"'s signature doesn'"'"'t match the exchange" />' \
          'id="ssh-pq-kex-unproven" severity="fail"' 'id="ssh-pq-key-exchange" severity="fail"' '<ssh verdict="not-ready"'
      fi
      kill $SERVER $EXTRA 2>/dev/null; wait $SERVER $EXTRA 2>/dev/null; SERVER=; EXTRA=
    done
  fi

  # ML-DSA host keys (OpenSSH 10.4 and later; since 10.6 without @openssh.com).
  if ssh-keygen -q -t mldsa44-ed25519 -N '' -f "$DIR/ssh_host_mldsa" 2>/dev/null; then
    pq=$(cut -d" " -f1 "$DIR/ssh_host_mldsa.pub")
    NAME="real sshd, $pq host key"
    PORT=$((PORT + 1))
    "$SSHD" -D -e -f /dev/null -p "$PORT" -h "$DIR/ssh_host_mldsa" -h "$DIR/ssh_host_key" -o PidFile=none -o ListenAddress=127.0.0.1 \
      -o HostKeyAlgorithms="$pq",ssh-ed25519 2>"$DIR/sshd.log" & SERVER=$!
    for _ in $(seq 50); do python3 -c "import socket; socket.create_connection(('127.0.0.1', $PORT), 1)" 2>/dev/null && break; sleep 0.1; done
    run "$DIR/none" --ssh "127.0.0.1:$PORT"
    expect '<ssh-host-key-proof host-key="'"$pq"'" result="proven" />' 'id="ssh-pq-host-key" severity="pass"' '<ssh verdict="post-quantum"'
    kill $SERVER 2>/dev/null; wait $SERVER 2>/dev/null; SERVER=
  fi

  # mlkem768nistp256-sha256 (OpenSSH 10.5 has it), with ecdh-sha2-nistp256 to compare with.
  if "$SSHD" -G -f /dev/null -h "$DIR/ssh_host_key" -o KexAlgorithms=mlkem768nistp256-sha256 >/dev/null 2>&1; then
    [ -f "$DIR/ssh_host_ecdsa" ] || ssh-keygen -q -t ecdsa -b 384 -N '' -f "$DIR/ssh_host_ecdsa"
    for result in proven failed; do
      NAME="real sshd, mlkem768nistp256-sha256 $result"
      PORT=$((PORT + 2))
      "$SSHD" -D -e -f /dev/null -p "$((PORT - 1))" -h "$DIR/ssh_host_ecdsa" -o PidFile=none -o ListenAddress=127.0.0.1 \
        -o KexAlgorithms=mlkem768nistp256-sha256,ecdh-sha2-nistp256 2>"$DIR/sshd.log" & SERVER=$!
      target=$((PORT - 1))
      if [ "$result" = failed ]; then python3 tests/ssh_tamper_proxy.py "$PORT" "$((PORT - 1))" & EXTRA=$!; target=$PORT; fi
      for _ in $(seq 50); do python3 -c "import socket; socket.create_connection(('127.0.0.1', $target), 1)" 2>/dev/null && break; sleep 0.1; done
      run "$DIR/none" --ssh "127.0.0.1:$target"
      if [ "$result" = proven ]; then
        expect '<ssh-kex-proof kex="mlkem768nistp256-sha256" result="proven" host-key="ecdsa-sha2-nistp384" />' '<ssh verdict="key-exchange-ready"'
      else
        expect '<ssh-kex-proof kex="mlkem768nistp256-sha256" result="failed"' 'id="ssh-pq-kex-unproven" severity="fail"' '<ssh verdict="not-ready"'
      fi
      kill $SERVER $EXTRA 2>/dev/null; wait $SERVER $EXTRA 2>/dev/null; SERVER=; EXTRA=
    done
  fi
else
  echo "test_pqc_scan: no sshd, skipping the real SSH server tests"
fi

# ssh:// lines in a targets file, next to TLS ones.
NAME="SSH and TLS targets"
PORT=$((PORT + 1)); SSH_PORT=$PORT; PORT=$((PORT + 1))
python3 tests/ssh_server.py "$SSH_PORT" "SSH-2.0-test" "mlkem768x25519-sha256" "ssh-ed25519" & EXTRA=$!
$OPENSSL s_server -accept "$PORT" -quiet $(chain p384) >/dev/null 2>&1 & SERVER=$!
for _ in $(seq 50); do $OPENSSL s_client -connect "localhost:$PORT" </dev/null 2>&1 | grep -q '^CONNECTED' && break; sleep 0.1; done
printf 'ssh://127.0.0.1:%s\nlocalhost:%s\n' "$SSH_PORT" "$PORT" > "$DIR/targets"
run "$DIR/p384-root.crt" --targets="$DIR/targets"
expect '<sshtest host="127.0.0.1"' '<ssh verdict="key-exchange-ready"' '<ssltest host="localhost"' '<pqc verdict="key-exchange-ready"'

# ssh:// without a port means port 22, and must not read leftovers of the line, or stop the scan.
NAME="ssh:// without a port"
printf 'ssh://localhost\nssh://127.0.0.1\nlocalhost:%s\n' "$PORT" > "$DIR/targets2"
run "$DIR/p384-root.crt" --timeout=2 --targets="$DIR/targets2"
# Each line reaches port 22: as a test if an SSH server listens there, or as a connection error.
for host in localhost 127.0.0.1; do
  grep -qE "(Testing SSH server $host on port 22|host $host \\(.*\\) on port 22 )" "$DIR/out.txt" ||
    { echo "FAILED $NAME: $host was not tried on port 22"; sed 's/^/    /' "$DIR/out.txt"; failures=$((failures + 1)); }
done
expect "<ssltest host=\"localhost\" sniname=\"localhost\" port=\"$PORT\">"
refuse 'Invalid port'

# The same targets, as a CycloneDX CBOM and a SARIF log.
NAME="SSH and TLS targets, --cbom and --sarif"
run "$DIR/p384-root.crt" --targets="$DIR/targets" --cbom="$DIR/out.cdx.json" --sarif="$DIR/out.sarif"
if python3 tests/check_export.py "$DIR/out.cdx.json" "$DIR/out.sarif" > "$DIR/export.txt"; then
  for want in "algorithm mlkem768x25519-sha256 kem 3 768" "algorithm ssh-ed25519 signature 0" "protocol ssh 2.0 protocol:127.0.0.1:$SSH_PORT:SSH" \
              "protocol tls 1.3 protocol:localhost:$PORT:TLSv1.3" "algorithm X25519MLKEM768 kem 3 768" "algorithm x25519 key-agree 0" \
              "certificate p384 <int> & co" "algorithm EC P-384 signature 0" "result weak-groups warning https://localhost:$PORT/"; do
    grep -qF -- "$want" "$DIR/export.txt" || { echo "FAILED $NAME: expected $want"; sed 's/^/    /' "$DIR/export.txt"; failures=$((failures + 1)); }
  done
  # INFO and PASS findings stay out of SARIF.  The fake SSH server can't do key exchange, so its ML-KEM offer is
  # only a claim: one warning, nothing else.
  grep -qF "result ssh-pq-key-exchange warning ssh://127.0.0.1:$SSH_PORT" "$DIR/export.txt" || { echo "FAILED $NAME: expected an unverified SSH warning"; failures=$((failures + 1)); }
  [ "$(grep -c '^result .* ssh://127.0.0.1' "$DIR/export.txt")" = 1 ] || { echo "FAILED $NAME: unexpected SSH result"; failures=$((failures + 1)); }
else
  echo "FAILED $NAME:"; sed 's/^/    /' "$DIR/export.txt"; failures=$((failures + 1))
fi
kill $SERVER $EXTRA 2>/dev/null; wait $SERVER $EXTRA 2>/dev/null; SERVER=; EXTRA=

# Malformed hybrid key shares, the origin server behind a CDN, and a policy's deadlines.
NAME="share checks, --origin and --policy"
ARGS="--policy=us-federal --origin=127.0.0.1 --fail-on=overdue" scan "$NAME" "$DIR/p384-root.crt" $(chain p384)
expect_exit 0
expect '<pqc-share-check case="bad-mlkem-key" reply="refused" alert="illegal_parameter"' 'id="hybrid-share-validation" severity="pass"' \
  '<pqc-origin ip="127.0.0.1" answered="1" group="X25519MLKEM768"' 'id="origin-pq-key-exchange" severity="pass"' \
  '<pqc-policy id="us-federal"' '<requirement profile="nist-key-establishment" when="by 31 December 2030" status="met"' \
  '<requirement profile="nist-signatures" when="by 31 December 2031" status="due"' 'id="policy-deadline" severity="info"'
refuse 'reply="accepted"'

NAME="origin without post-quantum"
# The CDN edge on 127.0.0.1 has X25519MLKEM768; the origin on ::1, the same port, does not.
PORT=$((PORT + 1))
$OPENSSL s_server -4 -accept "127.0.0.1:$PORT" -quiet $(chain p384) >/dev/null 2>&1 & SERVER=$!
$OPENSSL s_server -6 -accept "[::1]:$PORT" -quiet $(chain p384) -groups X25519:P-384 >/dev/null 2>&1 & EXTRA=$!
for _ in $(seq 50); do $OPENSSL s_client -connect "127.0.0.1:$PORT" </dev/null 2>&1 | grep -q '^CONNECTED' && break; sleep 0.1; done
run "$DIR/p384-root.crt" --sni-name=localhost --origin=::1 "127.0.0.1:$PORT"
kill $SERVER $EXTRA 2>/dev/null; wait $SERVER $EXTRA 2>/dev/null; SERVER=; EXTRA=
expect '<pqc-origin ip="::1" answered="1" group="x25519"' 'id="origin-pq-key-exchange" severity="fail"' '<pqc verdict="action-required"'

NAME="malformed hybrid key shares accepted"
PORT=$((PORT + 1))
python3 tests/lax_tls_server.py "$PORT" & EXTRA=$!
sleep 0.5
run none --timeout=2 "127.0.0.1:$PORT"
kill $EXTRA 2>/dev/null; wait $EXTRA 2>/dev/null; EXTRA=
expect '<pqc-share-check case="bad-mlkem-key" reply="accepted"' '<pqc-share-check case="zero-x25519" reply="accepted"' 'id="hybrid-share-validation" severity="fail"'

# A server that claims post-quantum groups in its ServerHello but can only complete classical handshakes.
NAME="post-quantum groups claimed but not completed"
PORT=$((PORT + 2))
$OPENSSL s_server -accept "$((PORT - 1))" -quiet $(chain p384) -groups X25519:P-384 >/dev/null 2>&1 & SERVER=$!
for _ in $(seq 50); do $OPENSSL s_client -connect "localhost:$((PORT - 1))" </dev/null 2>&1 | grep -q '^CONNECTED' && break; sleep 0.1; done
python3 tests/lax_tls_server.py "$PORT" "$((PORT - 1))" & EXTRA=$!
sleep 0.5
run "$DIR/p384-root.crt" --sni-name=localhost --timeout=2 "127.0.0.1:$PORT"
kill $SERVER $EXTRA 2>/dev/null; wait $SERVER $EXTRA 2>/dev/null; SERVER=; EXTRA=
expect 'name="X25519MLKEM768" kind="unproven"' 'id="pq-group-unproven" severity="fail"'
refuse 'id="pq-key-exchange" severity="pass"' 'verdict="key-exchange-ready"' 'verdict="post-quantum"'

# HTTP/3: a QUIC server on the same port number, over UDP.
if [ -x tests/quic_server ]; then
  for case in "X25519MLKEM768:X25519 pass" "X25519:P-256 fail" "none info"; do
    set -- $case
    NAME="--quic, QUIC groups $1"
    PORT=$((PORT + 1))
    $OPENSSL s_server -accept "$PORT" -quiet $(chain p384) >/dev/null 2>&1 & SERVER=$!
    for _ in $(seq 50); do $OPENSSL s_client -connect "localhost:$PORT" </dev/null 2>&1 | grep -q '^CONNECTED' && break; sleep 0.1; done
    if [ "$1" != none ]; then
      tests/quic_server "$PORT" "$DIR/p384.crt" "$DIR/p384.key" "$1" 2>"$DIR/quic.log" & EXTRA=$!
      for _ in $(seq 50); do $OPENSSL s_client -quic -alpn h3 -connect "127.0.0.1:$PORT" </dev/null 2>&1 | grep -q '^SSL handshake has read' && break; sleep 0.1; done
    fi
    run "$DIR/p384-root.crt" --quic --sni-name=localhost "127.0.0.1:$PORT"
    kill $SERVER $EXTRA 2>/dev/null; wait $SERVER $EXTRA 2>/dev/null; SERVER=; EXTRA=
    case $2 in
      pass) expect '<pqc-quic answered="1" group="X25519MLKEM768" />' 'id="quic-pq-key-exchange" severity="pass"' 'verdict="key-exchange-ready"' ;;
      fail) expect '<pqc-quic answered="1" group="x25519" />' 'id="quic-pq-key-exchange" severity="fail"' 'verdict="action-required"' ;;
      info) expect '<pqc-quic answered="0" group="" />' 'id="quic-pq-key-exchange" severity="info"' 'verdict="key-exchange-ready"' ;;
    esac
  done
else
  echo "test_pqc_scan: no tests/quic_server (it needs OpenSSL 3.5 or later), skipping the QUIC tests"
fi
NAME="--quic needs --pqc"
"$SSLSCAN" --quic localhost >"$DIR/out.txt" 2>&1; [ $? -eq 1 ] || { echo "FAILED $NAME"; failures=$((failures + 1)); }

# IKEv2 responders (UDP).
for mode in pq classical cookie none garbage partial; do
  NAME="IKEv2 $mode"
  PORT=$((PORT + 1))
  python3 tests/ike_responder.py "$PORT" "$mode" & EXTRA=$!
  sleep 0.5
  run none --ike --fail-on=unreachable "127.0.0.1:$PORT"
  kill $EXTRA 2>/dev/null; wait $EXTRA 2>/dev/null; EXTRA=
  case $mode in
    pq|cookie) expect_exit 0; expect '<ike verdict="key-exchange-ready" intermediate="1"' 'type="addke1" id="36" name="ML-KEM-768"' 'id="ike-pq-key-exchange" severity="pass"' ;;
    classical) expect_exit 0; expect '<ike verdict="not-ready" intermediate="0"' 'type="key_exchange" id="19" name="ECP-256"' 'id="ike-pq-key-exchange" severity="fail"' ;;
    none) expect_exit 0; expect '<ike verdict="inconclusive"' 'id="ike-no-proposal" severity="warn"' ;;
    garbage) expect_exit 3; expect '<ike verdict="inconclusive" />' ;;
    partial) expect_exit 0; expect '<ike verdict="inconclusive"' 'asked for key exchange ECP-256'; refuse 'severity="pass"' ;;
  esac
done

# --ike-prove, against a responder with real keys (it needs the Python cryptography package with ML-KEM).
if python3 -c 'from cryptography.hazmat.primitives.asymmetric import mlkem; mlkem.MLKEM768PrivateKey.generate()' 2>/dev/null; then
  for mode in prove-gcm prove-cbc prove-pure prove-liar prove-silent prove-refuse prove-junk; do
    NAME="--ike-prove $mode"
    PORT=$((PORT + 1))
    python3 tests/ike_responder.py "$PORT" "$mode" & EXTRA=$!
    sleep 0.5
    run none --ike --ike-prove --fail-on=not-ready "127.0.0.1:$PORT"
    kill $EXTRA 2>/dev/null; wait $EXTRA 2>/dev/null; EXTRA=
    case $mode in
      prove-gcm|prove-cbc|prove-junk) expect_exit 0; expect '<ike-kex-proof kex="ML-KEM-768" result="proven" notify="24" />' 'id="ike-pq-key-exchange" severity="pass" text="IKEv2 negotiates ML-KEM-768 as additional key exchange 1, after Curve25519 (RFC 9370). The responder' ;;
      prove-pure) expect_exit 0; expect '<ike-kex-proof kex="ML-KEM-768" result="proven" notify="24" />' 'as its only key exchange. The responder' ;;
      prove-liar) expect_exit 3; expect 'result="failed"' 'error="the IKE_AUTH response uses the keys from before ML-KEM-768"' 'id="ike-pq-kex-unproven" severity="fail"' '<ike verdict="not-ready"' ;;
      prove-silent) expect_exit 0; expect 'result="unverified"' 'error="no protected answer to IKE_AUTH"' 'id="ike-pq-key-exchange" severity="warn"' '<ike verdict="key-exchange-ready"' ;;
      prove-refuse) expect_exit 3; expect 'result="failed"' 'error="it answered the ML-KEM-768 exchange with notification 7"' 'id="ike-pq-kex-unproven" severity="fail"' ;;
    esac
  done
  NAME="--ike without --ike-prove sends no IKE_AUTH"
  PORT=$((PORT + 1))
  python3 tests/ike_responder.py "$PORT" prove-liar & EXTRA=$!
  sleep 0.5
  run none --ike "127.0.0.1:$PORT"
  kill $EXTRA 2>/dev/null; wait $EXTRA 2>/dev/null; EXTRA=
  expect_exit 0; expect 'id="ike-pq-key-exchange" severity="pass"'; refuse 'ike-kex-proof'
else
  echo "test_pqc_scan: the Python cryptography package has no ML-KEM, skipping the --ike-prove tests"
fi

NAME="ike:// targets, --cbom and --sarif"
PORT=$((PORT + 1)); IKE_PQ=$PORT; PORT=$((PORT + 1)); IKE_CLASSICAL=$PORT
python3 tests/ike_responder.py "$IKE_PQ" pq & SERVER=$!
python3 tests/ike_responder.py "$IKE_CLASSICAL" classical & EXTRA=$!
sleep 0.5
printf 'ike://127.0.0.1:%s\nike://127.0.0.1:%s\n' "$IKE_PQ" "$IKE_CLASSICAL" > "$DIR/ike-targets"
run none --targets="$DIR/ike-targets" --cbom="$DIR/ike.cdx.json" --sarif="$DIR/ike.sarif"
kill $SERVER $EXTRA 2>/dev/null; wait $SERVER $EXTRA 2>/dev/null; SERVER=; EXTRA=
if python3 tests/check_export.py "$DIR/ike.cdx.json" "$DIR/ike.sarif" > "$DIR/export.txt"; then
  for want in "protocol ike 2.0 protocol:127.0.0.1:$IKE_PQ:IKEv2" "algorithm ML-KEM-768 kem 3 768" "algorithm Curve25519 key-agree 0" \
              "algorithm AES-GCM-16-256 ae" "result ike-pq-key-exchange error ike://127.0.0.1:$IKE_CLASSICAL"; do
    grep -qF -- "$want" "$DIR/export.txt" || { echo "FAILED $NAME: expected $want"; sed 's/^/    /' "$DIR/export.txt"; failures=$((failures + 1)); }
  done
else
  echo "FAILED $NAME:"; sed 's/^/    /' "$DIR/export.txt"; failures=$((failures + 1))
fi

for bad in "--origin=127.0.0.1 localhost:1" "--pqc --policy=nope localhost:1" "--policy=nist localhost:1" "--ssh --ike localhost:1" \
           "--ike --fail-on=overdue localhost:1" "--pqc --origin=a;b localhost:1" "--ike-prove localhost:1" "--pqc --ike-prove localhost:1"; do
  NAME="refused: $bad"
  "$SSLSCAN" $bad > "$DIR/out.txt" 2>&1
  [ $? = 1 ] || { echo "FAILED $NAME"; cat "$DIR/out.txt"; failures=$((failures + 1)); }
done

NAME="--fail-on when no host is tested"
"$SSLSCAN" --pqc --fail-on=unreachable --targets="$DIR/no-such-file" > "$DIR/out.txt" 2>&1
[ $? = 3 ] && grep -q 'no host was tested' "$DIR/out.txt" || { echo "FAILED $NAME"; cat "$DIR/out.txt"; failures=$((failures + 1)); }
: > "$DIR/empty"
"$SSLSCAN" --pqc --fail-on=unreachable --targets="$DIR/empty" > "$DIR/out.txt" 2>&1
[ $? = 3 ] || { echo "FAILED $NAME (empty file)"; cat "$DIR/out.txt"; failures=$((failures + 1)); }

NAME="--sarif without --pqc or --ssh"
"$SSLSCAN" --sarif="$DIR/x.sarif" localhost:1 > "$DIR/out.txt" 2>&1
[ $? = 1 ] && grep -q 'needs one of them' "$DIR/out.txt" || { echo "FAILED $NAME"; cat "$DIR/out.txt"; failures=$((failures + 1)); }
NAME="--cbom and --json both on STDOUT"
"$SSLSCAN" --json --cbom=- localhost:1 > "$DIR/out.txt" 2>&1
[ $? = 1 ] && grep -q "can't both write to STDOUT" "$DIR/out.txt" || { echo "FAILED $NAME"; cat "$DIR/out.txt"; failures=$((failures + 1)); }

[ "$failures" -eq 0 ] && echo "test_pqc_scan: all tests passed"
exit $((failures != 0))
