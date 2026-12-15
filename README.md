# sslscan-pqc

[![ci](https://github.com/sourcefrenchy/sslscan-pqc/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/sourcefrenchy/sslscan-pqc/actions/workflows/ci.yml)

**A fork of [rbsec/sslscan](https://github.com/rbsec/sslscan) that adds post-quantum readiness checks.** It is maintained as a fork in its own right. Everything else is the work of rbsec and the sslscan contributors, under the same licence.

| | |
|---|---|
| Forked on | 8 December 2026 |
| Forked from | `master` at [`27a1663`](https://github.com/rbsec/sslscan/commit/27a166306f0b0a4fd6a1038df4e715b590782795) (4 December 2026), two commits after release 2.2.4 |
| Branch | `master` |

## What's new in 2.2.4-pqc5

Scan a whole estate, see what to fix first, and notice when something gets worse.

| Try this | What you get |
|---|---|
| `sslscan --pqc --targets=hosts.txt --parallel=16` | many hosts at once, and a [summary](#many-hosts) of the estate |
| `sslscan --pqc --nmap=scan.xml` | a scan of what [nmap found](#many-hosts) |
| `sslscan --pqc --targets=hosts.txt --html=report.html` | [a report](#html-report) to send to people who don't use a terminal |
| `sslscan --pqc --targets=hosts.txt --baseline=last-week.json` | [what changed](#what-changed) since an earlier scan, and a CI gate for it |
| `sslscan --pqc --fix example.com` | [configuration to paste](#configuration-to-paste) for nginx, Apache, HAProxy, OpenSSH or strongSwan |
| [Download it](#install) | ready-made binaries for Linux, macOS and Windows, and a container image |

A list of hosts now ends with where you stand (this and the other examples are real output, from test servers on one machine):

```
3 of 6 hosts have post-quantum key exchange
       1  post-quantum: key exchange and certificates or host keys
       2  key-exchange-ready: nothing urgent left
       2  not-ready: traffic recorded today could be decrypted later
       1  unreachable: nothing is known

Fix first:
  1. [FAIL] No post-quantum key exchange for browsers - 2 hosts
     -> Enable X25519MLKEM768. This is the most urgent fix. OpenSSL 3.5 or later does so by default; if you set a group list yourself, add it there.
     api.localhost:8444, intranet.localhost:8445
```

<img src="docs/report.png" alt="The HTML report: 3 of 6 hosts have post-quantum key exchange, a bar with the verdicts, and what to fix first" width="640">

## Install

Each [release](https://github.com/sourcefrenchy/sslscan-pqc/releases) has binaries that need nothing else installed: `linux-x64`, `linux-arm64`, `macos-x64`, `macos-arm64` and `windows-x64`. With the [GitHub CLI](https://cli.github.com), for example on Linux:

    gh release download 2.2.4-pqc5 -R sourcefrenchy/sslscan-pqc -p '*linux-x64*' -p SHA256SUMS
    sha256sum --check --ignore-missing SHA256SUMS     # macOS: shasum -a 256 --check --ignore-missing SHA256SUMS
    gh attestation verify sslscan-pqc-2.2.4-pqc5-linux-x64.tar.gz --repo sourcefrenchy/sslscan-pqc
    tar -xzf sslscan-pqc-2.2.4-pqc5-linux-x64.tar.gz

The attestation proves that GitHub built the file from this repository. The macOS binaries (macOS 11 or later) are signed with a Developer ID and notarized by Apple; a Mac that runs a download for the first time needs to be online to check that. The Windows binary is not signed, and has no `--parallel`.

> [!NOTE]
> **Yes, we see the irony.** This tool tells you off for classical cryptography, and then arrives signed with RSA-2048 (Apple's notarization), Ed25519 (the git tag) and ECDSA (GitHub's attestation). Our own release would get a stern `[INFO]` from our own scanner. Apple and GitHub don't offer us anything post-quantum yet, so we bring our own: releases after 2.2.4-pqc5 also carry an ML-DSA-87 signature. Practise what you scan.

To check that signature, which covers all files through `SHA256SUMS`, use OpenSSL 3.5 or later and [`release-key.pem`](release-key.pem) from this repository:

    gh release download <version> -R sourcefrenchy/sslscan-pqc -p 'SHA256SUMS*'
    openssl pkeyutl -verify -rawin -pubin -inkey release-key.pem -in SHA256SUMS -sigfile SHA256SUMS.mldsa87

Or run the container image, for x64 and arm64:

    docker run --rm ghcr.io/sourcefrenchy/sslscan-pqc:2.2.4-pqc5 --pqc example.com
    docker run --rm -v "$PWD/ca.pem:/ca.pem:ro" -e SSL_CERT_FILE=/ca.pem ghcr.io/sourcefrenchy/sslscan-pqc:2.2.4-pqc5 --pqc intranet.example.com    # with a private CA

To build it yourself, see [Building](#building).

## Why now

- **The standards are ready.** NIST published ML-KEM, ML-DSA and SLH-DSA in August 2024. In October 2026 its final transition plan, [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), set the dates: RSA and elliptic curves are deprecated after 2030 and disallowed after 2035.
- **NSA said to move immediately.** On 2 December 2026 it [told National Security Systems to speed up](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), citing undisclosed findings by AI companies as well as quantum computing, and published [a list of actions](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF). A [joint US government statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) adds that the findings are not an immediate and widespread threat.
- **Industry backed it the same day.** Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI and Oracle published a [joint statement](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography) supporting a move to the NIST standards as soon as possible.

Traffic recorded today can be decrypted later, so key exchange comes first. This fork answers two questions about a server: is it ready, and what should be fixed next? [The status report](docs/pqc-status-2026-12-08.md) has the details and sources. This project is independent and not endorsed by any of these organisations.

## Using it

    ./sslscan --pqc example.com
    ./sslscan --pqc --targets=hosts.txt --xml=results.xml
    ./sslscan --pqc --targets=hosts.txt --json=results.json

`--pqc` runs this assessment instead of the normal scan. A normal scan only gains the fixes listed in the Changelog. It looks at what the server negotiates with a current browser, which post-quantum groups it accepts, and at the key of every certificate in each chain it can serve, including the root from the local trust store. It then gives one of five verdicts:

| Verdict (XML and JSON value) | Meaning |
|---|---|
| `not-ready` | No standard post-quantum key exchange. Traffic recorded today could be decrypted later. |
| `action-required` | Post-quantum key exchange works, but there is at least one FAIL finding, such as a P-256 CA key. |
| `key-exchange-ready` | Nothing urgent is left. Certificates are still classical, as on every public site today. |
| `post-quantum` | Key exchange and a full certificate chain are post-quantum, and the chain verifies against a trusted root for the name scanned (the SNI name, or the host). |
| `inconclusive` | The server stopped answering (scan again with `--sleep=500`), refused every connection, or its certificates could not be read. |

It also reports separately on published guidance: NCSC's post-quantum TLS profiles, hybrid key exchange as wanted by the EU, Germany's BSI and France's ANSSI, what Australia's ISM will still approve after 2030, NIST's approved post-quantum key establishment and signatures, Chrome's 15 March 2027 P-256 CA change, and NSA's CNSA 1.0 and CNSA 2.0. They differ: `X25519MLKEM768` meets NCSC's and NIST's, for example, but not CNSA 2.0, which needs pure ML-KEM-1024 and ML-DSA-87. Hybrids such as `SecP384r1MLKEM1024` don't count for CNSA 2.0 either: its [TLS profile](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/) (section 7.2.1) requires the server to choose `MLKEM1024` and to accept no other group. The NIST results are about algorithms only; a scan can't tell whether the server uses a FIPS 140 validated module.

### Many hosts

    ./sslscan --pqc --targets=hosts.txt --parallel=16 --json=results.json
    nmap -sV -oX scan.xml 192.0.2.0/24 && ./sslscan --pqc --nmap=scan.xml --parallel=16

`--parallel=<n>` scans up to n hosts (1 to 64) at a time, each in a process of its own. The output is the same as without it, in the order of the list. If the scan of one host crashes, the others go on, that host is reported as not connected, and the exit code is 1 (3 with `--fail-on`). A hostile server can send its answers one byte at a time, so with or without `--parallel` each connection has a time limit, and a host whose scan takes more than an hour counts as not finished, with the same exit codes. `--sleep` applies to each host separately. It is not available on Windows.

`--nmap=<file>` scans the open TLS, SSH and IKEv2 ports of an nmap result, from `-oX` or `-oG`. Run nmap with `-sV`, which is how it finds TLS on unusual ports. Prefer `-oX`: it keeps the names you gave nmap, which are needed for SNI. Ports that need STARTTLS or have no TLS are skipped, and counted on stderr. With `--ssh` or `--ike`, only those ports are scanned.

With more than one host and `--pqc`, `--ssh` or `--ike`, the scan ends with a summary: how many hosts have each verdict, and what to fix first, by severity and number of hosts. The JSON output has it as `summary`.

### HTML report

    ./sslscan --pqc --targets=hosts.txt --html=report.html

`--html=<file>` writes the summary, every host with its findings, and configuration to paste, as one page for people. It has no scripts and loads nothing, so it can be mailed, archived or printed. It also shows the changes if you use `--baseline`. The page lists your weak servers: share it accordingly.

### What changed

    ./sslscan --pqc --targets=hosts.txt --json=last-week.json
    ./sslscan --pqc --targets=hosts.txt --baseline=last-week.json --fail-on=regressed

`--baseline=<file>` compares each host with an earlier scan, saved with `--json`:

```
Compared with the earlier scan: 1 regressed, 1 improved, 4 unchanged

Regressed:
  api.localhost:8444 (tls)  key-exchange-ready -> not-ready
    - The verdict went from key-exchange-ready to not-ready
    - Key exchange groups no longer accepted: X25519MLKEM768
    ...
Improved:
  mail.localhost:8446 (tls)  not-ready -> key-exchange-ready
    + The verdict went from not-ready to key-exchange-ready
    + Key exchange groups newly accepted: X25519MLKEM768
    ...
```

`--fail-on=regressed` exits with 3 only if a host got worse, so a CI job can start today, with servers that aren't ready yet, and still catch a step back. `--json` may name the same file as `--baseline`, which makes each run compare with the one before. The file is only replaced when every host has been scanned, and not when `--fail-on=regressed` fails: running the job again doesn't make it pass. The new results are then in a file with `.new` added to the name; rename it to accept them. Compare scans made with the same options: a check that only one of them made is not counted as better or worse, except that a check which passed before and is missing now is a step back. If the scan is interrupted there is no comparison, and `--fail-on=regressed` fails. Hosts that are no longer in the list are shown as removed. With `--nmap`, that includes hosts that are down; add `removed` to `--fail-on` to fail on them.

### Configuration to paste

    ./sslscan --pqc --fix example.com

`--fix` adds configuration for what the scan found, for the software the server says it runs, or else for all that it could be:

```
nginx (pq-key-exchange, tls12-p384)
  File:     nginx.conf, in the http block. Replace lines that set the same there and in server blocks
  Requires: nginx 1.13.0 or later, with OpenSSL 3.5 or later.

    ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;

  Check:    nginx -t
  Source:   https://nginx.org/en/docs/http/ngx_http_ssl_module.html
```

It covers nginx, Apache httpd and HAProxy for TLS, OpenSSH, and strongSwan. The scan only sees what the server answers, not its configuration, so read each piece before you use it, run the check it names, and keep a session open when you change SSH. `make check` applies the configuration to real nginx, Apache httpd, HAProxy and OpenSSH servers, and scans them again; the one for strongSwan comes from its documentation only.

### Deadlines

`--policy` picks whose deadlines the scan reports, as a `policy-deadline` finding and a "Deadlines" section: INFO while a requirement is more than a year away, WARN within a year, FAIL once it has passed (which also makes the verdict `action-required`). The guidance results above are the same whatever the policy.

| `--policy=` | Requirement | Due |
|---|---|---|
| `nist` (default) | NIST post-quantum key establishment and signatures ([NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd)) | end of 2035 |
| `us-federal` | the same, for high-value federal systems ([EO 14412](https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks)) | key establishment by 31 Dec 2030, signatures by 31 Dec 2031 |
| `cnsa2` | CNSA 2.0, for new National Security Systems | 1 Jan 2027 |
| `uk-ncsc` | NCSC post-quantum key exchange, for the highest-priority systems | 2031 |
| `eu` | hybrid key exchange, for high-risk systems (EU coordinated roadmap) | end of 2030 |
| `asd` | Australia's ISM after 2030 | end of 2030 |
| `chrome` | no P-256 CA key in the chain | 15 Mar 2027 |

`nist` is the default because it applies everywhere and asks for nothing that browsers and servers can't use today. `cnsa2` would fail nearly every public site, since no browser offers ML-KEM-1024 or accepts ML-DSA-87 certificates. `--fail-on=overdue` fails the run when a deadline has passed.

### Behind a CDN

A CDN can give visitors post-quantum key exchange while its own connection to your server stays classical. `--origin` makes a browser's offer to the origin server too, with the same SNI name, and compares:

    ./sslscan --pqc --origin=203.0.113.10 www.example.com

The finding `origin-pq-key-exchange` is a FAIL if the origin has no post-quantum key exchange. Many origins only accept the CDN's addresses: scan from one they allow. When a CDN answers without `--origin`, the `platform` finding suggests it.

For CNSA, the scanner connects as a CNSA client would, with CNSA algorithms first and others after them, and judges what the server picks. Having the right algorithms enabled is not enough: OpenSSL's default group order, for example, picks X25519 even when the client prefers P-384. `docs/pqc-status-2026-12-08.md` lists which NSA and NIST rules are checked and which can't be.

It also checks:

* whether the server can be reached at all with the large first message that browsers now send;
* whether it rejects malformed `X25519MLKEM768` key shares: an ML-KEM key with a coefficient out of range, a share one byte short, and an all-zero X25519 key. [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) and RFC 8446 have the server abort the handshake; a server that answers with a ServerHello instead is a FAIL (`hybrid-share-validation`);
* how long the certificate is valid, against the CA/Browser Forum's limits (200 days now, 100 from 15 March 2027, 47 from 15 March 2029). Automated renewal is how a site will move to post-quantum certificates;
* up to 8 addresses of the name, since they can be different servers;
* P-384 key exchange and Extended Master Secret on TLSv1.2;
* broken ciphers, RSA and DHE key exchange on TLSv1.2, and certificates with SHA-1 or short RSA keys;
* the HTTP `Server` header and a few CDN headers, to show where a change has to be made. This sends one `HEAD /` request, only on port 443 or if the server says it speaks HTTP.

A scan makes about 45 connections, more if the server doesn't answer or the name has several addresses.

`--quic` also makes a browser-like HTTP/3 offer over UDP to the same port, and reports the group of the completed QUIC handshake (`quic-pq-key-exchange`). HTTP/3 is often served by a different library or setting from TLS over TCP, so a site can be post-quantum on one and not the other; a classical group there is a FAIL. If nothing answers over QUIC, that is only noted.

Limits: only TLS over TCP, HTTP/3 with `--quic`, SSH, and the IKEv2 key exchange of IPsec VPNs are checked (not IPsec authentication or code signing), Merkle Tree Certificates are not detected, and servers that share one address behind a load balancer can't be told apart. Roots come from OpenSSL's trust store, which can differ from Chrome's; set `SSL_CERT_FILE` to use another bundle, such as your private CA's. A certificate chain only counts if the server proves it holds the key and it is issued for the name scanned, and only expiry dates are overlooked when following it to its root; a server that requires a client certificate on TLSv1.2 with RSA key exchange never proves this, so no chain is shown. Each post-quantum group the server chooses is then proven with a complete handshake, whose Finished message depends on the shared secret: a group that is chosen but never completes, while a classical one does, is a FAIL (`pq-group-unproven`) and doesn't count. The same goes for SSH's three ML-KEM key exchange methods (RFC 10042). Other algorithms (classical groups, signature schemes, the rest of the SSH list, IKEv2) are still taken from what the server announces.

### SSH

    ./sslscan --ssh server.example.com
    ./sslscan --ssh --targets=servers.txt --json=ssh.json

`--ssh` reads what an SSH server offers before anyone logs in: its version, and the key exchange methods, host key types, ciphers and MACs in its first message. For each RFC 10042 method it offers (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`), the scan also runs that exchange up to the server's signed reply and checks the host key's signature, which covers the shared secret: only a server that really did the ML-KEM exchange can make it. If one fails while a classical exchange (`curve25519-sha256`, `ecdh-sha2-nistp256` or `ecdh-sha2-nistp384`) completes, the finding `ssh-pq-kex-unproven` is a FAIL and that method doesn't count. `mlkem768x25519-sha256` and `mlkem768nistp256-sha256` are tested against OpenSSH 10.5; no released server has `mlkem1024nistp384-sha384` yet, so it is tested against the test suite's own server. If no exchange completes at all (the server hangs up, is too slow, or only has host key types the scan can't check), the offer is only a claim (`unverified` in the JSON `kex_proofs` list), and `ssh-pq-key-exchange` is a WARN rather than a PASS. It never logs in, and the host key isn't checked against `known_hosts`. No credentials are needed. In a `--targets` file, a line `ssh://host[:port]` scans that one host this way (on port 22 unless given), so TLS and SSH servers can share a file. SSH checks work on any Linux distribution; see [Building](#building) if yours has an OpenSSL older than 3.5.

| Key exchange | Treated as |
|---|---|
| `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` ([RFC 10042](https://www.rfc-editor.org/rfc/rfc10042.html)) | post-quantum (PASS) |
| `sntrup761x25519-sha512` ([RFC 9941](https://www.rfc-editor.org/rfc/rfc9941.html)) | post-quantum, but not a NIST algorithm (WARN) |
| `mlkem512-sha256`, `mlkem768-sha256`, `mlkem1024-sha384` | pure ML-KEM from an Internet-Draft (WARN) |
| anything else | classical (FAIL if nothing post-quantum is offered) |

It also flags SHA-1 and 1024-bit key exchange, `ssh-rsa` and `ssh-dss` host keys, and OpenSSH older than 9.9 (from the version it announces; distributions sometimes backport ML-KEM). ML-DSA host keys (`ssh-mldsa-44`, `ssh-mldsa-65`, `ssh-mldsa-87`, `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`, and `ssh-mldsa44-ed25519@openssh.com`) are recognised, but they are still Internet-Drafts. OpenSSH 10.6 uses `ssh-mldsa44-ed25519` (ML-DSA-44 with Ed25519) by default; versions 10.4 and 10.5 call the same key `ssh-mldsa44-ed25519@openssh.com`, and only use it if `HostKeyAlgorithms` lists it. Under either name, when a server offers it, the scan runs a key exchange signed by that key and checks both halves of the signature. If that fails while a classical host key signs the same exchange, the finding `ssh-pq-host-key-unproven` is a FAIL and the key doesn't count. Tested against OpenSSH 10.5; the name of 10.6 against the test suite's own server. Its certificate form doesn't count, since the CA's own signature may be classical. Only these exact names count as post-quantum, for host keys and key exchange alike. The verdicts are the same as for TLS, with host keys in place of certificates. Which method a client ends up with depends on the client's own list: OpenSSH 10.0 and later put `mlkem768x25519-sha256` first, but vendors can change that.

### IKEv2 (IPsec VPNs)

    ./sslscan --ike vpn.example.com
    ./sslscan --ike --ike-prove vpn.example.com               # also check that ML-KEM really works
    ./sslscan --targets=servers.txt --sarif=findings.sarif    # with ike://host lines

`--ike` sends an IKE_SA_INIT request to UDP port 500 and reads which proposal the responder chooses. It offers AES-GCM and AES-CBC with SHA-2, Curve25519, the NIST curves and MODP-2048 to 4096, and ML-KEM-512, 768 and 1024, both as the main key exchange and as an additional one ([RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html), with IANA's IDs from [draft-ietf-ipsecme-ikev2-mlkem](https://datatracker.ietf.org/doc/draft-ietf-ipsecme-ikev2-mlkem/)). It follows a COOKIE request and a request for another group, and goes no further: no authentication, nothing is set up. In a `--targets` file, a line `ike://host[:port]` does this for one host.

The finding `ike-pq-key-exchange` is a PASS when ML-KEM is negotiated and a FAIL otherwise; the verdict is `key-exchange-ready` or `not-ready` (authentication is not tested). If the responder chooses none of the proposals, the result is `inconclusive`. Many VPN gateways only answer configured peers, or rate-limit; a host that never answers is reported as unreachable. With strongSwan 6, a proposal such as `aes256gcm16-prfsha384-x25519-ke1_mlkem768` adds ML-KEM.

Choosing ML-KEM in IKE_SA_INIT is only a claim: a gateway can choose it and then fail the exchange. One strongSwan 6.0 package does exactly that, because it was built without ML-KEM. `--ike-prove` checks it. The scan runs the exchange again with the proposal the responder chose: IKE_SA_INIT, then the ML-KEM exchange in IKE_INTERMEDIATE when ML-KEM is an additional key exchange, then an IKE_AUTH request. That request uses the made-up identity `sslscan-pq-key-exchange-test.invalid` and a random AUTH value, so it can never authenticate. The responder's answer, normally AUTHENTICATION_FAILED, is encrypted and integrity-protected with keys derived from every key exchange, including ML-KEM. If the answer checks out with those keys, the exchange is proven. If the responder answers with the keys from before ML-KEM, or refuses the ML-KEM exchange it chose, the finding `ike-pq-kex-unproven` is a FAIL and ML-KEM doesn't count. Answers that don't decrypt with either set of keys are ignored, so a forged datagram can't change the result. If no protected answer comes back (some gateways stay silent for a peer they don't know), `ike-pq-key-exchange` is a WARN rather than a PASS.

`--ike-prove` is off by default because the gateway logs that IKE_AUTH as a failed authentication, which can raise alerts or temporarily ban the scanning address. Only use it on gateways you are allowed to test. It works with every proposal sslscan offers (AES-GCM, or AES-CBC with HMAC-SHA2, and any of its key exchanges before ML-KEM) and was tested against strongSwan 6.2.

### Use in CI

`--fail-on` sets exit code 3 when a host meets any of the listed conditions, and prints why on stderr:

    ./sslscan --pqc --fail-on=not-ready,inconclusive,p256-ca --targets=hosts.txt

The conditions are `unreachable`; and with `--pqc`, `--ssh` or `--ike` a verdict (`not-ready`, `action-required` for that or worse, `not-post-quantum`, `inconclusive`), `fail` or `warn` for any finding that severe, a guidance id such as `cnsa-2.0` or `eu-acm-3.0` (TLS only; an unknown result counts as not met), `overdue` when a `--policy` deadline has passed (TLS only), `regressed` when a host got worse than in the [`--baseline`](#what-changed) scan, `removed` when one of its hosts wasn't scanned this time, or a finding id such as `p256-ca`, which fails whenever that finding is reported as anything but a pass (some, such as `pq-authentication`, are only INFO). Finding ids apply to their own protocol: `ssh-*` ids to SSH servers, `ike-*` ids to IKEv2 responders, the others to TLS. `inconclusive` also covers hosts that can't be reached, and a run that tests no host at all, or skips a line of the list, always exits with 3. Exit code 1 means that the command was wrong, or that some results are missing: a scan crashed, an nmap file is cut off, or an output file could not be written.

### JSON output

`--json` prints the results as JSON and nothing else; `--json=<file>` writes them to a file next to the normal output. It works for normal scans too. With [jq](https://jqlang.org):

    # One line per host
    ./sslscan --pqc --json --targets=hosts.txt | jq -r '.results[] | [.host, .pqc.verdict // "no result"] | @tsv'

    # What to fix
    ./sslscan --pqc --json example.com | jq -r '.results[].pqc.findings[] | select(.severity == "fail") | .text + " -> " + .action'

    # Which guidance is met
    ./sslscan --pqc --json example.com | jq '.results[].pqc.profiles | map_values(.met)'

    # Hosts that still accept old protocols (normal scan)
    ./sslscan --json --targets=hosts.txt | jq -r '.results[] | select(.protocols["TLSv1.0"] or .protocols["TLSv1.1"]) | .host'

`results` has one entry for each host, in order. If `connected` is false, `errors` says why. `protocol` is `tls`, `ssh` or `ike`. `summary` is there for a list of hosts, `comparison` with `--baseline`, and `fixes` in each host with `--fix`. A test that didn't run has no key, while one that found nothing has an empty list. Times are in UTC. `key.bits` is the real size of a certificate's key; for elliptic curves the XML gives half of that. A chain that doesn't verify has a `verify_error`. OCSP responses are shown as the server stapled them, with `verified` false: their signature is not checked. `format` will change if a later version breaks compatibility.

### CBOM and SARIF

    ./sslscan --pqc --targets=hosts.txt --cbom=inventory.cdx.json --sarif=findings.sarif

`--cbom=<file>` writes a [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) cryptography bill of materials: one protocol component for each TLS version, SSH server or IKEv2 responder, with its cipher suites, and the key exchange groups, signature schemes, certificates and SSH algorithms it accepts. Each algorithm has its primitive and, where it has one, its NIST post-quantum security category (`nistQuantumSecurityLevel`: 0 for classical, 3 for ML-KEM-768, 5 for ML-KEM-1024 or ML-DSA-87). It works for normal scans too; with `--pqc` the groups and certificate chains come from the post-quantum checks.

`--sarif=<file>` writes the FAIL findings as errors and the WARN ones as warnings in a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) log, one rule for each finding id. It needs `--pqc`, `--ssh` or `--ike`. Each result points at the endpoint (`https://host:port/`, `ssh://host:port` or `ike://host:port`), not at a file, so tools that place results on source lines may show them without a location. Hosts that can't be reached are left out; use `--fail-on=unreachable` for those.

Both accept `-` for stdout, if no other output uses it, and are written when the scan ends, as is `--html`.

The policy is in `pqc.c`. `make check` runs its tests, using `python3` and the `openssl` (3.5 or later) command named by `OPENSSL`. `make fuzz` fuzzes the parsers of what servers send (TLS ServerHello, SSH KEXINIT and key exchange reply, IKEv2 response, HTTP headers), of JSON files and of target lists, with AddressSanitizer and UBSan, for `FUZZ_SECONDS` (default 300); it needs a clang with libFuzzer, named by `FUZZ_CC`. `make analyze` runs the clang static analyzer over all of the source and fails on any report; the clang is named by `ANALYZE_CC` (default `FUZZ_CC`).

## Building

Building works as in upstream sslscan and needs OpenSSL 3.5 or later.

On Linux, distributions with OpenSSL 3.5 (Debian 13, for example) build with their own packages:

    sudo apt install build-essential libssl-dev zlib1g-dev
    make
    make check    # also needs python3 and openssl; tests against a real sshd if one is installed

Older ones, such as Ubuntu 24.04 or Debian 12, have OpenSSL 3.0: `make static` builds OpenSSL 3.5 and zlib into the binary instead (it needs `curl` and `perl`). Their sources are downloaded from GitHub and checked against the SHA-256 sums in `deps.mk`. A static binary uses the CA certificates of the system it runs on; set `SSL_CERT_FILE` if it finds none.

On macOS, with OpenSSL from MacPorts:

    CPPFLAGS=-I/opt/local/include LDFLAGS=-L/opt/local/lib make
    CPPFLAGS=-I/opt/local/include LDFLAGS=-L/opt/local/lib OPENSSL=/opt/local/bin/openssl make check

## Everything else

The rest of the original documentation applies unchanged: Linux, Docker, Windows and macOS builds, the XML format, certificate names, cipher strength and the history of sslscan. Read it in [the original README](https://github.com/sourcefrenchy/sslscan-pqc/blob/27a166306f0b0a4fd6a1038df4e715b590782795/README.md), as it was when this fork was made. Upstream's current version is at [rbsec/sslscan](https://github.com/rbsec/sslscan).
