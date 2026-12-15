/* Post-quantum readiness policy.  See pqc.h. */
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#ifndef _MSC_VER
#include <strings.h>
#else
#define strncasecmp _strnicmp
#endif

#include "pqc.h"

#define SRC_NSA2 "NSA PP-26-4956, action 2"
#define SRC_NSA4 "NSA PP-26-4956, action 4"
#define SRC_FAQ "NSA CNSA 2.0 FAQ, Oct 2026"
#define SRC_CHROME "Chrome Security, 3 Dec 2026"
#define SRC_NCSC "NCSC, Using TLS to protect data"
#define SRC_RFC "RFC 10024"
#define SRC_SP52 "NIST SP 800-52r2"
#define SRC_MOZILLA "Mozilla, 3 Dec 2026"
#define SRC_CABF "CA/Browser Forum ballot SC-081"
#define SRC_IKE "draft-ietf-ipsecme-ikev2-mlkem; RFC 9370"

#define DAY 86400
/* When public CAs may issue certificates valid for at most 200, 100 and 47 days (ballot SC-081). */
#define CABF_200_DAYS ((time_t)1773532800) /* 2026-03-15 */
#define CABF_100_DAYS ((time_t)1805068800) /* 2027-03-15 */
#define CABF_47_DAYS ((time_t)1868227200)  /* 2029-03-15 */

static const struct pqc_group pqc_groups[] = {
  {GROUP_SECP256R1, "secp256r1", PQC_GROUP_CLASSICAL},
  {GROUP_SECP384R1, "secp384r1", PQC_GROUP_CLASSICAL},
  {GROUP_SECP521R1, "secp521r1", PQC_GROUP_CLASSICAL},
  {GROUP_X25519, "x25519", PQC_GROUP_CLASSICAL},
  {GROUP_X448, "x448", PQC_GROUP_CLASSICAL},
  {GROUP_FFDHE2048, "ffdhe2048", PQC_GROUP_CLASSICAL},
  {GROUP_FFDHE3072, "ffdhe3072", PQC_GROUP_CLASSICAL},
  {GROUP_FFDHE4096, "ffdhe4096", PQC_GROUP_CLASSICAL},
  {GROUP_MLKEM512, "MLKEM512", PQC_GROUP_PURE},
  {GROUP_MLKEM768, "MLKEM768", PQC_GROUP_PURE},
  {GROUP_MLKEM1024, "MLKEM1024", PQC_GROUP_PURE},
  {GROUP_SECP256R1MLKEM768, "SecP256r1MLKEM768", PQC_GROUP_HYBRID},
  {GROUP_X25519MLKEM768, "X25519MLKEM768", PQC_GROUP_HYBRID},
  {GROUP_SECP384R1MLKEM1024, "SecP384r1MLKEM1024", PQC_GROUP_HYBRID},
  /* IANA TLS Supported Groups registry, December 2026. */
  {GROUP_SECP256R1MLKEM512, "SecP256r1MLKEM512", PQC_GROUP_DRAFT},
  {GROUP_MLKEM512X25519, "MLKEM512X25519", PQC_GROUP_DRAFT},
  {GROUP_CURVESM2MLKEM768, "curveSM2MLKEM768", PQC_GROUP_DRAFT},
  {GROUP_MLKEM1024X448, "MLKEM1024X448", PQC_GROUP_DRAFT},
  {GROUP_X25519KYBER768, "X25519Kyber768Draft00", PQC_GROUP_OBSOLETE},
  {GROUP_SECP256R1KYBER768, "SecP256r1Kyber768Draft00", PQC_GROUP_OBSOLETE},
};

const struct pqc_group *pqc_group_lookup(uint16_t id) {
  for (size_t i = 0; i < sizeof(pqc_groups) / sizeof(pqc_groups[0]); i++)
    if (pqc_groups[i].id == id)
      return &pqc_groups[i];
  return NULL;
}

/* By name, ignoring case; OpenSSL also calls secp256r1 and secp384r1 P-256 and P-384. */
const struct pqc_group *pqc_group_by_name(const char *name) {
  if (strcasecmp(name, "P-256") == 0)
    name = "secp256r1";
  else if (strcasecmp(name, "P-384") == 0)
    name = "secp384r1";
  else if (strcasecmp(name, "P-521") == 0)
    name = "secp521r1";
  for (size_t i = 0; i < sizeof(pqc_groups) / sizeof(pqc_groups[0]); i++)
    if (strcasecmp(pqc_groups[i].name, name) == 0)
      return &pqc_groups[i];
  return NULL;
}

const char *pqc_group_name(uint16_t id) {
  const struct pqc_group *g = pqc_group_lookup(id);
  return g ? g->name : (id ? "unknown" : "none");
}

/* Composite ML-DSA (RFC 10073, section 6).  The same OID names the key and the signature.  OpenSSL doesn't
 * know these yet, so they are recognised by number.  Returns the ML-DSA level, or 0 if the OID is not one. */
int pqc_composite_mldsa(const char *oid, char *name, size_t len) {
  static const char *const names[] = {
    "MLDSA44-RSA2048-PSS-SHA256", "MLDSA44-RSA2048-PKCS15-SHA256", "MLDSA44-Ed25519-SHA512", "MLDSA44-ECDSA-P256-SHA256",
    "MLDSA65-RSA3072-PSS-SHA512", "MLDSA65-RSA3072-PKCS15-SHA512", "MLDSA65-RSA4096-PSS-SHA512", "MLDSA65-RSA4096-PKCS15-SHA512",
    "MLDSA65-ECDSA-P256-SHA512", "MLDSA65-ECDSA-P384-SHA512", "MLDSA65-ECDSA-brainpoolP256r1-SHA512", "MLDSA65-Ed25519-SHA512",
    "MLDSA87-ECDSA-P384-SHA512", "MLDSA87-ECDSA-brainpoolP384r1-SHA512", "MLDSA87-Ed448-SHAKE256", "MLDSA87-RSA3072-PSS-SHA512",
    "MLDSA87-RSA4096-PSS-SHA512", "MLDSA87-ECDSA-P521-SHA512"};
  static const char prefix[] = "1.3.6.1.5.5.7.6.";
  char *end = NULL;

  if (oid == NULL || strncmp(oid, prefix, sizeof(prefix) - 1) != 0 || !isdigit((unsigned char)oid[sizeof(prefix) - 1]))
    return 0;
  long arc = strtol(oid + sizeof(prefix) - 1, &end, 10);
  if (*end != '\0' || arc < 37 || arc > 54)
    return 0;
  const char *n = names[arc - 37];
  if (name != NULL && len > 0)
    snprintf(name, len, "%s", n);
  return atoi(n + 5);
}

int pqc_group_is_standard_pq(uint16_t id) {
  const struct pqc_group *g = pqc_group_lookup(id);
  return g && (g->kind == PQC_GROUP_HYBRID || g->kind == PQC_GROUP_PURE);
}

/* Parses a TLS record holding a ServerHello.  Returns 1 on success, or 0 if the data is not a well-formed ServerHello.  The input is untrusted. */
int pqc_parse_server_hello(const unsigned char *r, size_t len, struct pqc_server_hello *out) {
  /* SHA-256("HelloRetryRequest"), the fixed Random that marks a HelloRetryRequest. */
  static const unsigned char hrr[32] = {
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};

  memset(out, 0, sizeof(*out));

  /* Record header (5), handshake header (4), version (2), random (32), session ID length (1). */
  if (r == NULL || len < 44 || r[0] != 0x16 || r[5] != 0x02)
    return 0;

  /* Never look past the end of this handshake message, even if the record holds more. */
  size_t end = 9 + (((size_t)r[6] << 16) | ((size_t)r[7] << 8) | r[8]);
  if (end > len)
    return 0;

  size_t p = 44 + (size_t)r[43];
  if (p + 3 > end) /* Cipher suite (2) and compression method (1). */
    return 0;

  out->is_hrr = memcmp(r + 11, hrr, sizeof(hrr)) == 0;
  out->cipher = (uint16_t)(r[p] << 8 | r[p + 1]);
  p += 3;

  if (p == end) /* Extensions are optional before TLSv1.3. */
    return 1;
  if (p + 2 > end)
    return 0;
  size_t ext_end = p + 2 + (size_t)(r[p] << 8 | r[p + 1]);
  p += 2;
  if (ext_end > end)
    return 0;

  while (p < ext_end) {
    if (p + 4 > ext_end)
      return 0;
    unsigned int type = r[p] << 8 | r[p + 1];
    size_t ext_len = (size_t)(r[p + 2] << 8 | r[p + 3]);
    p += 4;
    if (p + ext_len > ext_end)
      return 0;

    if (type == 43 && ext_len == 2)      /* supported_versions */
      out->is_tls13 = (r[p] == 0x03 && r[p + 1] == 0x04);
    else if (type == 51 && ext_len >= 2) /* key_share */
      out->group = (uint16_t)(r[p] << 8 | r[p + 1]);

    p += ext_len;
  }
  return 1;
}

/* Finds a header by name.  Returns its length and points 'value' at it, or returns -1. */
static int http_header(const char *response, const char *name, const char **value) {
  size_t name_len = strlen(name);
  for (const char *line = strstr(response, "\r\n"); line != NULL; line = strstr(line, "\r\n")) {
    line += 2;
    if (*line == '\r' || *line == '\0') /* End of the headers. */
      break;
    if (strncasecmp(line, name, name_len) == 0 && line[name_len] == ':') {
      line += name_len + 1;
      line += strspn(line, " \t");
      *value = line;
      return (int)strcspn(line, "\r\n");
    }
  }
  return -1;
}

/* Works out which service answered.  The input is untrusted. */
void pqc_parse_http_headers(const char *response, struct pqc_software *out) {
  /* Seen on sites that use each service, December 2026. */
  static const struct { const char *platform, *header, *contains; } rules[] = {
    {"Akamai", "Server", "AkamaiGHost"}, {"Akamai", "Akamai-GRN", ""},
    {"Amazon CloudFront", "Via", "(CloudFront)"},
    {"Cloudflare", "Server", "cloudflare"},
    {"Fastly", "X-Served-By", "cache-"},
    {"Netlify", "Server", "Netlify"},
    {"Vercel", "Server", "Vercel"}};
  const char *value = NULL;
  char text[256];

  memset(out, 0, sizeof(*out));
  if (strncmp(response, "HTTP/", 5) != 0)
    return;

  int len = http_header(response, "Server", &value);
  for (int i = 0; i < len && i < (int)sizeof(out->server) - 1; i++)
    out->server[i] = (value[i] >= 0x20 && value[i] < 0x7f) ? value[i] : '?';
  const char *openssl = strstr(out->server, "OpenSSL/");
  if (openssl && sscanf(openssl, "OpenSSL/%3d.%3d", &out->openssl_major, &out->openssl_minor) != 2)
    out->openssl_major = out->openssl_minor = 0;

  for (size_t i = 0; i < sizeof(rules) / sizeof(rules[0]) && out->platform == NULL; i++) {
    len = http_header(response, rules[i].header, &value);
    if (len < 0)
      continue;
    snprintf(text, sizeof(text), "%.*s", len, value);
    if (strstr(text, rules[i].contains))
      out->platform = rules[i].platform;
  }
}

const char *pqc_verdict_id(enum pqc_verdict v) {
  switch (v) {
    case PQC_INCONCLUSIVE: return "inconclusive";
    case PQC_NOT_READY: return "not-ready";
    case PQC_ACTION_REQUIRED: return "action-required";
    case PQC_KEX_READY: return "key-exchange-ready";
    case PQC_FULL: return "post-quantum";
  }
  return "unknown";
}

const char *pqc_verdict_text(enum pqc_verdict v) {
  switch (v) {
    case PQC_INCONCLUSIVE: return "INCONCLUSIVE - not enough could be checked; see the WARN items";
    case PQC_NOT_READY: return "NOT READY - traffic recorded today could be decrypted later";
    case PQC_ACTION_REQUIRED: return "ACTION REQUIRED - post-quantum key exchange works, but fix the FAIL items";
    case PQC_KEX_READY: return "KEY EXCHANGE READY - authentication is not post-quantum yet";
    case PQC_FULL: return "POST-QUANTUM - key exchange and certificate chain";
  }
  return "UNKNOWN";
}

const char *pqc_severity_id(enum pqc_severity s) {
  switch (s) {
    case PQC_PASS: return "pass";
    case PQC_INFO: return "info";
    case PQC_WARN: return "warn";
    case PQC_FAIL: return "fail";
  }
  return "unknown";
}

const char *pqc_result_id(enum pqc_result r) {
  return r == PQC_YES ? "yes" : r == PQC_NO ? "no" : "unknown";
}

#if defined(__GNUC__) || defined(__clang__)
#define PRINTF_LIKE(f, a) __attribute__((format(printf, f, a)))
#else
#define PRINTF_LIKE(f, a)
#endif

PRINTF_LIKE(6, 7)
static void add(struct pqc_report *rep, const char *id, enum pqc_severity sev, const char *action, const char *source, const char *fmt, ...) {
  if (rep->n_findings >= PQC_MAX_FINDINGS)
    return;
  struct pqc_finding *f = &rep->findings[rep->n_findings++];
  f->id = id;
  f->severity = sev;
  f->action = action;
  f->source = source;
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(f->text, sizeof(f->text), fmt, ap);
  va_end(ap);
}

/* Marks a profile as not met, and adds to its list of what is missing. */
static void miss(struct pqc_profile *p, const char *what) {
  size_t len = strlen(p->missing);
  p->result = PQC_NO;
  if (strstr(p->missing, what) == NULL)
    snprintf(p->missing + len, sizeof(p->missing) - len, "%s%s", len ? ", " : "", what);
}

static int has_group(const struct pqc_facts *f, uint16_t id) {
  for (int i = 0; i < f->n_groups; i++)
    if (f->groups[i] == id)
      return 1;
  return 0;
}

static int has_kind(const struct pqc_facts *f, enum pqc_group_kind kind) {
  for (int i = 0; i < f->n_groups; i++) {
    const struct pqc_group *g = pqc_group_lookup(f->groups[i]);
    if (g && g->kind == kind)
      return 1;
  }
  return 0;
}

static int key_is_pq(const struct pqc_cert *c) {
  return c->key_type == PQC_KEY_MLDSA || c->key_type == PQC_KEY_SLHDSA || c->key_type == PQC_KEY_COMPOSITE;
}

/* CNSA 1.0 keys: P-384 only, or RSA of at least 3072 bits (PP-26-4956, table II). */
static int key_is_cnsa1(const struct pqc_cert *c) {
  if (c->key_type == PQC_KEY_RSA)
    return c->key_bits >= 3072;
  return c->key_type == PQC_KEY_EC && c->is_nist_curve && c->key_bits == 384;
}

/* P-521 is not in the suite, but action 1 of the advisory doesn't list it among the curves to look for either. */
static int key_is_strong(const struct pqc_cert *c) {
  return key_is_cnsa1(c) || (c->key_type == PQC_KEY_EC && c->is_nist_curve && c->key_bits == 521);
}

/* A root's signature over itself is not a security boundary, so it is never judged. */
static int signature_matters(const struct pqc_chain *ch, int i) {
  return !(ch->certs[i].self_signed && i == ch->n_certs - 1 && i > 0);
}

/* Every certificate the server offered has a post-quantum key, so clients that offer only classical signatures are refused. */
static int only_pq_certificates(const struct pqc_facts *f) {
  for (int i = 0; i < f->n_chains; i++)
    if (!key_is_pq(&f->chains[i].certs[0]))
      return 0;
  return f->n_chains > 0;
}

static int chain_is_pq(const struct pqc_chain *ch) {
  for (int i = 0; i < ch->n_certs; i++)
    if (!key_is_pq(&ch->certs[i]) || (signature_matters(ch, i) && !ch->certs[i].sig_is_pq))
      return 0;
  return ch->n_certs > 0;
}

/* Whether the chain reaches a root, either from the trust store or sent by the server. */
static int chain_is_complete(const struct pqc_chain *ch) {
  return ch->trusted || (ch->n_certs > 0 && ch->certs[ch->n_certs - 1].self_signed);
}

/* A profile can't be confirmed if part of the chain was never seen. */
static void chain_seen(struct pqc_profile *p, const struct pqc_chain *ch) {
  if (p->result == PQC_YES && !chain_is_complete(ch)) {
    p->result = PQC_UNKNOWN;
    snprintf(p->missing, sizeof(p->missing), "the root CA was not seen");
  }
}

static void no_certificate_seen(struct pqc_profile *p) {
  if (p->result == PQC_YES) {
    p->result = PQC_UNKNOWN;
    snprintf(p->missing, sizeof(p->missing), "no certificate could be read");
  }
}

/* Nor if the connection that shows what the server prefers was lost. */
static void session_seen(struct pqc_profile *p, const struct pqc_session *s) {
  if (p->result == PQC_YES && s->unanswered) {
    p->result = PQC_UNKNOWN;
    snprintf(p->missing, sizeof(p->missing), "the server stopped answering");
  }
}

static int chain_is_mldsa87(const struct pqc_chain *ch) {
  for (int i = 0; i < ch->n_certs; i++)
    if (ch->certs[i].key_type != PQC_KEY_MLDSA || ch->certs[i].key_bits != 87 || strcmp(ch->certs[i].sig_name, "ML-DSA-87") != 0)
      return 0;
  return ch->n_certs > 0;
}

static const struct pqc_cert *find_p256_ca(const struct pqc_chain *ch) {
  for (int i = 1; i < ch->n_certs; i++)
    if (ch->certs[i].is_p256)
      return &ch->certs[i];
  return NULL;
}

/* Every attempt was refused, so the server needs something that the scanner doesn't offer. */
static int nothing_negotiated(const struct pqc_facts *f) {
  return !f->ssl_legacy && !f->tls10 && !f->tls11 && !f->tls12 && !f->tls13;
}

/* Whether post-quantum key exchange was not seen, but can't be ruled out either. */
static int is_inconclusive(const struct pqc_facts *f) {
  return (f->unanswered > 0 || nothing_negotiated(f)) && !f->browser_offer_fails && f->browser_group == 0 && !has_kind(f, PQC_GROUP_HYBRID) && !has_kind(f, PQC_GROUP_PURE);
}

/* How far the results can be trusted, and whether they hold for every visitor. */
static void assess_reachability(const struct pqc_facts *f, struct pqc_report *rep) {
  if (f->unanswered && !f->browser_offer_fails)
    add(rep, "incomplete", PQC_WARN, "The server may limit connections. Scan again later, or slow down with --sleep=500.", NULL,
        "%d tests got no answer, so something the server supports may be missing here", f->unanswered);
  else if (is_inconclusive(f))
    add(rep, "nothing-negotiated", PQC_WARN, "Check the port and the SNI name. The server may also require algorithms that sslscan doesn't offer.", NULL,
        "The server refused every SSL and TLS version, so its key exchange is unknown");

  if (f->browser_offer_fails)
    add(rep, "browser-offer-fails", PQC_FAIL, "Find what drops it by scanning from inside your network too, then update that system. ML-KEM makes the first message too big for one packet, which some old TLS software can't handle.", SRC_RFC,
        "The server can't be reached with the post-quantum offer that browsers make, only without it");

  char classical[160] = "";
  int pq = 0;
  for (int i = 0; i < f->n_addresses; i++) {
    const struct pqc_address *a = &f->addresses[i];
    size_t len = strlen(classical);
    if (!a->answered)
      continue;
    if (pqc_group_is_standard_pq(a->group))
      pq = 1;
    else
      snprintf(classical + len, sizeof(classical) - len, " %s", a->ip);
  }
  if (pq && classical[0])
    add(rep, "mixed-addresses", PQC_FAIL, "Give every server behind this name the same TLS configuration.", SRC_NSA2,
        "Some addresses of this name give browsers post-quantum key exchange, but these don't:%s", classical);
}

/* Who has to make the change. */
static void assess_software(const struct pqc_facts *f, struct pqc_report *rep, int has_pq_kex) {
  const struct pqc_software *s = &f->software;
  if (s->platform)
    add(rep, "platform", PQC_INFO, "TLS settings for visitors are changed there, not on your own server. Scan the server behind it too, with --origin=<its address>.", NULL,
        "%s answers for this name", s->platform);
  else if (!has_pq_kex && s->openssl_major && (s->openssl_major < 3 || (s->openssl_major == 3 && s->openssl_minor < 5)))
    add(rep, "old-openssl", PQC_INFO, "Upgrade to OpenSSL 3.5 or later first. Older versions reject a group list that names X25519MLKEM768.", NULL,
        "The Server header says OpenSSL %d.%d, which has no ML-KEM of its own", s->openssl_major, s->openssl_minor);
}

static void assess_protocols(const struct pqc_facts *f, struct pqc_report *rep) {
  if (!f->tls13 && is_inconclusive(f))
    ; /* Reported by assess_reachability(). */
  else if (!f->tls13)
    add(rep, "tls13", PQC_FAIL, "Enable TLSv1.3. It is the only version that supports post-quantum key exchange.", SRC_NSA2,
        "TLSv1.3 is not available");
  else
    add(rep, "tls13", PQC_PASS, NULL, NULL, "TLSv1.3 is enabled");

  if (f->ssl_legacy || f->tls10 || f->tls11)
    add(rep, "legacy-protocols", PQC_FAIL, "Disable SSLv2, SSLv3, TLSv1.0 and TLSv1.1.", SRC_NCSC,
        "Obsolete protocols are enabled:%s%s%s", f->ssl_legacy ? " SSLv2/SSLv3" : "", f->tls10 ? " TLSv1.0" : "", f->tls11 ? " TLSv1.1" : "");

  if (f->tls12 && f->tls13)
    add(rep, "tls12", PQC_INFO, "Plan to retire TLSv1.2 once your clients allow it. Until then limit it to ECDHE with AES-GCM.", SRC_NCSC,
        "TLSv1.2 is also enabled; sessions that use it are never post-quantum");
}

/* Flags what is weak without a quantum computer, or makes decrypting recorded traffic easier. */
static void assess_weak_today(const struct pqc_facts *f, struct pqc_report *rep) {
  if (f->weak_cipher)
    add(rep, "broken-ciphers", PQC_FAIL, "Allow only AES-GCM and ChaCha20-Poly1305. Run a full scan to list every cipher.", SRC_SP52,
        "A broken cipher is accepted: %s", f->weak_cipher);
  if (f->rsa_transport || f->dhe)
    add(rep, "obsolete-key-exchange", PQC_WARN, "Limit TLSv1.2 to ECDHE cipher suites.", "RFC 10015",
        "TLSv1.2 accepts key exchange that is now forbidden:%s%s", f->rsa_transport ? " RSA (one stolen or broken key decrypts all recorded sessions)" : "", f->dhe ? " DHE" : "");

  for (int c = 0; c < f->n_chains; c++)
    for (int i = 0; i < f->chains[c].n_certs; i++) {
      const struct pqc_cert *x = &f->chains[c].certs[i];
      int weak_key = x->key_type == PQC_KEY_RSA && x->key_bits < 2048;
      if (weak_key || (signature_matters(&f->chains[c], i) && x->sig_hash_bits > 0 && x->sig_hash_bits <= 160)) {
        add(rep, "weak-certificate", PQC_FAIL, "Replace this certificate now.", "NIST SP 800-131A",
            "Certificate '%s' can be attacked today: %s", x->subject, weak_key ? x->key_name : x->sig_name);
        return;
      }
    }
}

/* Flags classical groups that NSA wants removed, and algorithms that NIST doesn't approve. */
static void assess_weak_algorithms(const struct pqc_facts *f, struct pqc_report *rep) {
  static const uint16_t weak[] = {GROUP_X25519, GROUP_SECP256R1, GROUP_X448, GROUP_FFDHE2048};
  char names[160] = "";
  for (size_t i = 0; i < sizeof(weak) / sizeof(weak[0]); i++)
    if (has_group(f, weak[i])) {
      size_t len = strlen(names);
      snprintf(names + len, sizeof(names) - len, " %s", pqc_group_name(weak[i]));
    }
  for (size_t i = 0; i < sizeof(weak) / sizeof(weak[0]); i++)
    if (f->cnsa1_tls12.group == weak[i] || f->p256_tls12.group == weak[i]) {
      size_t len = strlen(names);
      snprintf(names + len, sizeof(names) - len, " %s (TLSv1.2)", pqc_group_name(weak[i]));
    }
  if (names[0])
    add(rep, "weak-groups", PQC_WARN, "Keep P-384 as the classical fallback and remove these when your clients allow. NCSC still accepts P-256 for compatibility.", SRC_NSA2,
        "Classical key exchange outside CNSA 1.0 is accepted:%s", names);

  int x25519 = has_group(f, GROUP_X25519), x448 = has_group(f, GROUP_X448);
  if (x25519 || x448 || f->chacha20)
    add(rep, "nist-unapproved", PQC_INFO, "Only matters if you must follow NIST rules, such as US federal systems. X25519 inside a hybrid with ML-KEM is fine.", "NIST SP 800-52r2; SP 800-131A r3 draft",
        "Accepted, but not NIST-approved on their own:%s%s%s", x25519 ? " x25519" : "", x448 ? " x448" : "", f->chacha20 ? " ChaCha20-Poly1305" : "");
}

/* TLSv1.2 will never be post-quantum, but it can be made as strong as it gets. */
static void assess_tls12(const struct pqc_facts *f, struct pqc_report *rep) {
  const struct pqc_session *s = &f->cnsa1_tls12;
  if (!f->tls12 || !s->connected)
    return;
  if (s->group == GROUP_SECP384R1)
    add(rep, "tls12-p384", PQC_PASS, NULL, NULL, "TLSv1.2 uses P-384 key exchange for clients that prefer it");
  else if (s->group != 0)
    add(rep, "tls12-p384", PQC_WARN, "Enable P-384 for key exchange and put it ahead of X25519 and P-256. This is an interim step for clients that can't use TLSv1.3.", SRC_MOZILLA,
        "TLSv1.2 uses %s even for clients that prefer P-384", pqc_group_name(s->group));
  if (s->no_ems)
    add(rep, "extended-master-secret", PQC_WARN, "Update the TLS library or enable the extension (RFC 7627), or disable TLSv1.2.", "EU ACM 3.0; BSI TR-02102-2",
        "TLSv1.2 works without Extended Master Secret, which protects against session mix-up attacks");
}

/* Returns 1 if the server has standard post-quantum key exchange. */
/* Post-quantum support that is only claimed: worse than none, since clients that offer it fail. */
static void assess_unproven(const struct pqc_facts *f, struct pqc_report *rep) {
  char list[160] = "";
  for (int i = 0; i < f->n_unproven; i++) {
    size_t len = strlen(list);
    snprintf(list + len, sizeof(list) - len, " %s", pqc_group_name(f->unproven[i]));
  }
  if (list[0])
    add(rep, "pq-group-unproven", PQC_FAIL, "Check the TLS software and anything in front of it: clients that offer these groups can't connect, and the groups are not counted here.", SRC_RFC,
        "The server chooses post-quantum groups in its ServerHello, but no handshake with them completes, while a classical one does:%s", list);
}

static int assess_key_exchange(const struct pqc_facts *f, struct pqc_report *rep) {
  int standard = has_kind(f, PQC_GROUP_HYBRID) || has_kind(f, PQC_GROUP_PURE);
  int browser_pq = pqc_group_is_standard_pq(f->browser_group);

  if (has_kind(f, PQC_GROUP_OBSOLETE))
    add(rep, "obsolete-kyber", standard ? PQC_WARN : PQC_FAIL, "Update the TLS library and replace the draft Kyber groups with X25519MLKEM768.", SRC_RFC,
        "Pre-standard Kyber key exchange is enabled; current clients no longer offer it");

  if (!f->tls13)
    return 0;

  if (is_inconclusive(f))
    return 0;

  if (!standard) {
    add(rep, "pq-key-exchange", PQC_FAIL, "Enable X25519MLKEM768. This is the most urgent fix. OpenSSL 3.5 or later does so by default; if you set a group list yourself, add it there.", SRC_NSA2,
        "No standard post-quantum key exchange: recorded traffic is exposed to 'harvest now, decrypt later'");
    return 0;
  }

  if (browser_pq)
    add(rep, "pq-key-exchange", PQC_PASS, NULL, NULL, "Current browsers negotiate post-quantum key exchange (%s)", pqc_group_name(f->browser_group));
  else if (f->browser_group != 0)
    add(rep, "pq-key-exchange", PQC_FAIL, "Enable X25519MLKEM768 and put it first. It is the hybrid that browsers offer.", SRC_CHROME,
        "Post-quantum groups are enabled, but a current browser still gets %s", pqc_group_name(f->browser_group));
  else if (has_group(f, GROUP_X25519MLKEM768) && only_pq_certificates(f))
    add(rep, "pq-auth-only", PQC_WARN, "If browsers or other clients without ML-DSA must connect, also serve an RSA or ECDSA certificate; the server picks one by what the client offers. Otherwise check that every client supports ML-DSA.", NULL,
        "Only clients that offer ML-DSA signatures can connect, so browsers are refused. Their key exchange would be accepted");
  else if (has_group(f, GROUP_X25519MLKEM768))
    add(rep, "pq-key-exchange", PQC_WARN, "If browsers must connect, check that there is an RSA or ECDSA certificate and that they can use TLSv1.3.", NULL,
        "Post-quantum key exchange works, but not for a client that offers exactly what a browser does");
  else
    add(rep, "pq-key-exchange", PQC_FAIL, "Enable X25519MLKEM768. It is the hybrid that browsers offer.", SRC_CHROME,
        "Post-quantum groups are enabled, but none that a current browser offers over TLSv1.3");

  if (browser_pq && f->hrr_upgrade < 0)
    add(rep, "hrr-upgrade", PQC_INFO, "Optional: with OpenSSL 3.5 or later, put X25519MLKEM768 in a tuple of its own ahead of the classical groups, such as 'X25519MLKEM768 / X25519:P-256'. It costs those clients a round trip.", SRC_RFC,
        "A client that lists X25519MLKEM768 but sends only an X25519 key share gets classical key exchange, not a request to retry. Browsers send both shares and are not affected");

  if (browser_pq && f->reversed_group != 0 && !pqc_group_is_standard_pq(f->reversed_group))
    add(rep, "pq-preference", PQC_WARN, "Make the server prefer its post-quantum groups over the client's order.", SRC_NCSC,
        "The server picks %s when a client supports post-quantum but lists it last", pqc_group_name(f->reversed_group));

  if (has_kind(f, PQC_GROUP_CLASSICAL))
    add(rep, "classical-fallback", PQC_INFO, "Keep this for public services. On internal services you control, remove classical groups.", SRC_NCSC "; NSA PP-26-4956, action 5",
        "Clients without post-quantum support can still connect using classical key exchange");
  return 1;
}

static void assess_chrome_deadline(const struct pqc_facts *f, struct pqc_report *rep) {
  const struct pqc_chain *main_chain = &f->chains[0];
  const struct pqc_cert *ca = find_p256_ca(main_chain);
  long days = (long)((PQC_CHROME_P256_DEADLINE - f->now) / 86400);

  if (f->browser_chain_lost) {
    rep->chrome2027.result = PQC_UNKNOWN;
    snprintf(rep->chrome2027.missing, sizeof(rep->chrome2027.missing), "the server stopped answering");
  } else if (ca && main_chain->trusted) {
    time_t expiry = main_chain->certs[0].not_after;
    miss(&rep->chrome2027, "a CA without a P-256 key");
    if (expiry != 0 && expiry < PQC_CHROME_P256_DEADLINE)
      add(rep, "p256-ca", PQC_FAIL, "The certificate expires before the deadline, so make sure its next renewal comes from a P-384 or RSA-3072+ CA. Check with your CA or CDN.", SRC_CHROME,
          "CA '%s' has a P-256 key; Chrome plans to reject it from 15 March 2027 (%ld days left)", ca->subject, days > 0 ? days : 0);
    else
      add(rep, "p256-ca", PQC_FAIL, "The certificate outlives the deadline: replace it early with one from a P-384 or RSA-3072+ CA.", SRC_CHROME,
          "CA '%s' has a P-256 key; Chrome plans to reject it from 15 March 2027 (%ld days left)", ca->subject, days > 0 ? days : 0);
  } else if (ca) {
    rep->chrome2027.result = PQC_UNKNOWN;
    add(rep, "p256-ca", PQC_WARN, "If this is a public CA, replace the certificate before 15 March 2027. If it is private, rebuild the CA on P-384, or on ML-DSA if clients allow.", SRC_NSA4,
        "CA '%s' has a P-256 key, but the chain does not reach a root in the local trust store", ca->subject);
  } else if (chain_is_complete(main_chain)) {
    rep->chrome2027.result = PQC_YES;
    add(rep, "p256-ca", PQC_PASS, NULL, NULL, "No P-256 CA key in the chain (Chrome's 15 March 2027 change)");
  } else {
    rep->chrome2027.result = PQC_UNKNOWN;
    add(rep, "p256-ca", PQC_WARN, "Serve the full intermediate chain, or point SSL_CERT_FILE at the right CA bundle, then scan again.", NULL,
        "The chain is incomplete, so the CA keys could not all be checked");
  }

  for (int i = f->browser_chain_lost ? 0 : 1; i < f->n_chains; i++) {
    ca = find_p256_ca(&f->chains[i]);
    if (ca)
      add(rep, "p256-ca-alternate", PQC_WARN, "Replace this certificate too, or remove it.", SRC_CHROME,
          "The alternate chain (%s) uses CA '%s', which has a P-256 key", f->chains[i].label, ca->subject);
  }
}

static void assess_certificates(const struct pqc_facts *f, struct pqc_report *rep) {
  if (f->n_chains == 0) {
    rep->chrome2027.result = PQC_UNKNOWN;
    add(rep, "certificate", PQC_WARN, "Check whether the server requires a client certificate or a specific SNI name.", NULL, "No certificate could be retrieved");
    return;
  }

  assess_chrome_deadline(f, rep);

  /* If the root was never seen, the "incomplete" warning already explains the failure. */
  for (int i = 0; i < f->n_chains; i++)
    if (f->chains[i].verify_error[0] != '\0' && chain_is_complete(&f->chains[i])) {
      add(rep, "chain-invalid", PQC_WARN, "Clients that check certificates will refuse to connect. Renew or reissue the certificate that fails.", NULL,
          "The certificate chain for %s does not verify: %s", f->chains[i].label ? f->chains[i].label : "clients", f->chains[i].verify_error);
      break; /* One is enough to act on. */
    }

  const struct pqc_cert *leaf = &f->chains[0].certs[0];
  if (!key_is_pq(leaf) && !key_is_strong(leaf))
    add(rep, "leaf-key", PQC_WARN, "At the next renewal use a P-384 or RSA-3072 key. This is an interim step, not a post-quantum one.", SRC_NSA4,
        "The server's own key is %s, below the CNSA 1.0 baseline", leaf->key_name);

  int pq = -1;
  for (int i = 0; i < f->n_chains && pq < 0; i++)
    if (key_is_pq(&f->chains[i].certs[0]))
      pq = i;
  if (pq < 0)
    add(rep, "pq-authentication", PQC_INFO, "Public sites: wait for Merkle Tree Certificates and automate renewal now. Private PKI: start an ML-DSA CA.", SRC_CHROME "; NSA PP-26-4956, action 3; NIST IR 8547",
        "Certificates use classical signatures. This is not a 'decrypt later' risk, but NIST deprecates them all after 2030, P-384 and RSA-3072 included, and disallows them after 2035");
  else if (chain_is_pq(&f->chains[pq]))
    add(rep, "pq-authentication", PQC_PASS, NULL, NULL, "A post-quantum certificate chain is available (%s)", f->chains[pq].certs[0].key_name);
  else
    add(rep, "pq-authentication", PQC_WARN, "Reissue from a CA whose own key and signature are ML-DSA.", SRC_NSA4,
        "The server key is post-quantum (%s), but its chain still relies on classical signatures", f->chains[pq].certs[0].key_name);
}


/* Whether the server rejects malformed X25519MLKEM768 key shares instead of using them. */
static void assess_share_checks(const struct pqc_facts *f, struct pqc_report *rep) {
  static const char *const cases[PQC_SHARE_CASES] = {"an invalid ML-KEM public key", "one byte missing", "an all-zero X25519 key"};
  char accepted[160] = "", retried[160] = "";
  int tested = 0, rejected = 0, wrong_alert = -1;

  for (int i = 0; i < PQC_SHARE_CASES; i++) {
    const struct pqc_share_check *c = &f->share_checks[i];
    char *list = c->reply == PQC_SHARE_ACCEPTED ? accepted : c->reply == PQC_SHARE_RETRY ? retried : NULL;
    if (c->reply == PQC_SHARE_UNTESTED || c->reply == PQC_SHARE_SILENT)
      continue;
    tested++;
    if (list != NULL) {
      size_t len = strlen(list);
      snprintf(list + len, 160 - len, "%s%s", len ? ", " : "", cases[i]);
    } else
      rejected++;
    /* RFC 10024 names the alert for a public key that fails the FIPS 203 check. */
    if (i == PQC_SHARE_BAD_MLKEM && c->reply == PQC_SHARE_ALERT && c->alert != 47)
      wrong_alert = c->alert;
  }
  if (tested == 0)
    return;

  if (accepted[0])
    add(rep, "hybrid-share-validation", PQC_FAIL, "Update the TLS library. A server must check both halves of a hybrid key share and abort the handshake when either is invalid.", SRC_RFC "; RFC 8446, section 7.4.2",
        "The server accepted a malformed X25519MLKEM768 key share and answered with a ServerHello (%s)", accepted);
  else if (retried[0])
    add(rep, "hybrid-share-validation", PQC_INFO, "Optional: a malformed key share should end the handshake with illegal_parameter. Clients abort on this retry, so it is not exploitable.", SRC_RFC,
        "The server treats a malformed X25519MLKEM768 key share (%s) as missing and asks for another", retried);
  else if (wrong_alert >= 0)
    add(rep, "hybrid-share-validation", PQC_INFO, "Optional: RFC 10024 asks for the illegal_parameter alert here, which helps clients and monitoring tell the cause.", SRC_RFC,
        "Malformed X25519MLKEM768 key shares are rejected, but an invalid ML-KEM key gets the %s alert", pqc_tls_alert_name(wrong_alert));
  else if (rejected == tested)
    add(rep, "hybrid-share-validation", PQC_PASS, NULL, NULL, "Malformed X25519MLKEM768 key shares are rejected (%d of %d cases could be tested)", tested, PQC_SHARE_CASES);
}

/* The longest validity a public CA may give a certificate issued at 'when'. */
static int cabf_max_days(time_t when) {
  return when >= CABF_47_DAYS ? 47 : when >= CABF_100_DAYS ? 100 : when >= CABF_200_DAYS ? 200 : 398;
}

/* Short-lived certificates are how a site will switch to post-quantum ones: renewal has to be automated first. */
static void assess_lifetime(const struct pqc_facts *f, struct pqc_report *rep) {
  if (f->n_chains == 0 || !f->chains[0].trusted)
    return; /* The CA/Browser Forum's limits are for public CAs. */
  const struct pqc_cert *leaf = &f->chains[0].certs[0];
  if (leaf->not_before == 0 || leaf->not_after <= leaf->not_before)
    return;
  /* The validity period counts both ends: notAfter - notBefore + 1 second. */
  long days = (long)((leaf->not_after - leaf->not_before + DAY) / DAY);
  int allowed = cabf_max_days(leaf->not_before), next = cabf_max_days(f->now);

  if (days > allowed)
    add(rep, "certificate-lifetime", PQC_WARN, "If a public CA issued it, browsers may refuse it: replace it, and automate renewal (ACME).", SRC_CABF,
        "The certificate is valid for %ld days, longer than the %d days a public CA could issue when it was made. Fine for a private CA", days, allowed);
  else if (days > 47)
    add(rep, "certificate-lifetime", PQC_INFO, "Automate renewal (ACME) now. The same automation is how you will switch to post-quantum certificates.", SRC_CABF "; NSA PP-26-4956, action 4",
        "The certificate is valid for %ld days. Public CAs issue at most %d days now, 100 from 15 March 2027 and 47 from 15 March 2029", days, next);
  else
    add(rep, "certificate-lifetime", PQC_PASS, NULL, NULL, "The certificate is valid for %ld days, within the 47-day limit that public CAs reach in March 2029", days);
}

/* A CDN can give visitors post-quantum key exchange while its own connection to the origin stays classical. */
static void assess_origin(const struct pqc_facts *f, struct pqc_report *rep) {
  const struct pqc_address *o = &f->origin;
  if (!f->origin_tested)
    return;
  if (!o->answered)
    add(rep, "origin-pq-key-exchange", PQC_INFO, "The origin may only accept connections from the CDN. Scan it from an address it allows.", NULL,
        "The origin server %s did not complete a TLS handshake with sslscan", o->ip);
  else if (pqc_group_is_standard_pq(o->group))
    add(rep, "origin-pq-key-exchange", PQC_PASS, NULL, NULL, "The origin server %s also negotiates post-quantum key exchange (%s)", o->ip, pqc_group_name(o->group));
  else
    add(rep, "origin-pq-key-exchange", PQC_FAIL, "Enable X25519MLKEM768 on the origin server too, and check that the CDN uses it towards the origin.", SRC_NSA2,
        "The origin server %s gets %s, so traffic between the CDN and it is not post-quantum", o->ip, o->group ? pqc_group_name(o->group) : "no TLSv1.3");
}

/* HTTP/3 runs TLS inside QUIC, often in a different library or configuration from TLS over TCP. */
static void assess_quic(const struct pqc_facts *f, struct pqc_report *rep) {
  if (!f->quic_tested)
    return;
  const struct pqc_group *g = pqc_group_by_name(f->quic_group);
  if (!f->quic_answered)
    add(rep, "quic-pq-key-exchange", PQC_INFO, NULL, NULL, "No QUIC (HTTP/3) handshake completed on this UDP port, so only TLS over TCP was tested");
  else if (!f->quic_group[0])
    add(rep, "quic-pq-key-exchange", PQC_INFO, NULL, NULL, "A QUIC (HTTP/3) handshake completed, but OpenSSL didn't say which group it used");
  else if (g != NULL && pqc_group_is_standard_pq(g->id))
    add(rep, "quic-pq-key-exchange", PQC_PASS, NULL, NULL, "HTTP/3 (QUIC) negotiates post-quantum key exchange (%s)", g->name);
  else
    add(rep, "quic-pq-key-exchange", PQC_FAIL, "Enable X25519MLKEM768 for QUIC too: it is often a separate library or setting from TLS over TCP.", SRC_NSA2,
        "HTTP/3 (QUIC) negotiates %s, so browsers that use HTTP/3 get classical key exchange", f->quic_group[0] ? f->quic_group : "an unknown group");
}

static void assess_ncsc(const struct pqc_facts *f, struct pqc_report *rep) {
  if (!f->tls13)
    miss(&rep->ncsc, "TLSv1.3");
  if (!has_group(f, GROUP_X25519MLKEM768) && !has_group(f, GROUP_SECP256R1MLKEM768) && !has_group(f, GROUP_SECP384R1MLKEM1024) &&
      !has_group(f, GROUP_MLKEM768) && !has_group(f, GROUP_MLKEM1024))
    miss(&rep->ncsc, "an ML-KEM-768 or ML-KEM-1024 group");
}

/* ECCG Agreed Cryptographic Mechanisms 3.0, section 6.1 and note 62: ML-KEM "shall be combined with a classical" mechanism.
 * BSI accepts the same three groups (note on its TR-02102 page, after RFC 10024), and ANSSI-FT-115 recommends hybrids too. */
static void assess_eu(const struct pqc_facts *f, struct pqc_report *rep) {
  if (!f->tls13)
    miss(&rep->eu_kex, "TLSv1.3");
  if (!has_kind(f, PQC_GROUP_HYBRID))
    miss(&rep->eu_kex, "a hybrid ML-KEM group");
  else if (has_group(f, GROUP_X25519MLKEM768) && f->browser_group != 0 && !pqc_group_is_standard_pq(f->browser_group))
    miss(&rep->eu_kex, "the hybrid used when the client offers it");
}

/* ASD Information Security Manual, September 2026.  ML-KEM-768, ML-DSA-65, AES-128 and all classical public-key algorithms lose approval after
 * 2030.  A hybrid needs only one approved part (ISM-1996), and only the latest TLS version may be used (ISM-1139). */
static void assess_asd(const struct pqc_facts *f, struct pqc_profile *p) {
  const struct pqc_session *s = &f->cnsa2;
  if (!f->tls13)
    miss(p, "TLSv1.3");
  if (f->ssl_legacy || f->tls10 || f->tls11 || f->tls12)
    miss(p, "TLSv1.2 and older disabled");
  if (!has_group(f, GROUP_MLKEM1024) && !has_group(f, GROUP_SECP384R1MLKEM1024))
    miss(p, "an ML-KEM-1024 group");
  else if (s->connected && s->group != GROUP_MLKEM1024 && s->group != GROUP_SECP384R1MLKEM1024)
    miss(p, "ML-KEM-1024 preferred");
  if (s->connected && s->cipher != 0x1302)
    miss(p, "AES-256-GCM preferred");
  if (f->n_chains == 0) {
    no_certificate_seen(p);
    return;
  }
  if (s->unanswered)
    session_seen(p, s);
  else if (!s->connected || !chain_is_mldsa87(&f->chains[s->chain]))
    miss(p, "ML-DSA-87 certificate chain");
  else
    chain_seen(p, &f->chains[s->chain]);
}

/* NIST approves a hybrid as long as one component is approved, so X25519 in a hybrid with ML-KEM is fine (IR 8547, 3.2.1 and 4.1.2). */
static void assess_nist(const struct pqc_facts *f, struct pqc_report *rep) {
  if (!f->tls13)
    miss(&rep->nist_kex, "TLSv1.3");
  if (!has_kind(f, PQC_GROUP_HYBRID) && !has_kind(f, PQC_GROUP_PURE))
    miss(&rep->nist_kex, "an ML-KEM group");
  else if (has_group(f, GROUP_X25519MLKEM768) && f->browser_group != 0 && !pqc_group_is_standard_pq(f->browser_group))
    miss(&rep->nist_kex, "ML-KEM used when the client offers it");

  int pq = 0, pq_complete = 0;
  for (int i = 0; i < f->n_chains; i++)
    if (chain_is_pq(&f->chains[i])) {
      pq = 1;
      pq_complete |= chain_is_complete(&f->chains[i]);
    }
  if (f->n_chains == 0 || (pq && !pq_complete) || (!pq && f->cnsa2.unanswered))
    rep->nist_sig.result = PQC_UNKNOWN;
  else if (!pq)
    miss(&rep->nist_sig, "ML-DSA or SLH-DSA certificate chain");
}

/* Rules shared by both suites: RFC 9151 sections 5 and 7.3, and the CNSA 2.0 TLS draft, sections 2 and 12. */
static void assess_cnsa_common(const struct pqc_facts *f, struct pqc_profile *p) {
  if (f->ssl_legacy || f->tls10 || f->tls11)
    miss(p, "SSLv2 to TLSv1.1 disabled");
  if (f->early_data)
    miss(p, "early data (0-RTT) disabled");
}

/* RFC 9151 for the connection.  NSA's table sets a minimum of 3072 bits for DH, so larger groups are accepted too. */
static void assess_cnsa1_session(const struct pqc_session *s, int tls13, struct pqc_profile *p) {
  const char *on = tls13 ? "TLSv1.3" : "TLSv1.2";
  char text[96];
  int cipher_ok, kex_ok = s->group == GROUP_SECP384R1 || s->group == GROUP_FFDHE3072 || s->group == GROUP_FFDHE4096 || s->dh_bits >= 3072;
  int rsa_transport = !tls13 && s->cipher == 0x009d;

  if (s->unanswered)
    return;
  if (!s->connected) {
    snprintf(text, sizeof(text), "CNSA 1.0 algorithms on %s", on);
    miss(p, text);
    return;
  }
  if (tls13)
    cipher_ok = s->cipher == 0x1302;
  else /* ECDHE-ECDSA, ECDHE-RSA, RSA and DHE-RSA, all with AES-256-GCM and SHA-384. */
    cipher_ok = s->cipher == 0xc02c || s->cipher == 0xc030 || s->cipher == 0x009d || s->cipher == 0x009f;
  if (!cipher_ok) {
    snprintf(text, sizeof(text), "AES-256-GCM preferred on %s", on);
    miss(p, text);
  }
  if (!kex_ok && !rsa_transport) {
    snprintf(text, sizeof(text), "P-384 or DH-3072 key exchange preferred on %s", on);
    miss(p, text);
  }
  if (s->sig_hash_bits != 384 && !rsa_transport) {
    snprintf(text, sizeof(text), "SHA-384 handshake signature on %s", on);
    miss(p, text);
  }
}

/* RFC 8603 for the certificates. */
static void assess_cnsa1_chain(const struct pqc_chain *ch, struct pqc_profile *p) {
  for (int i = 0; i < ch->n_certs; i++) {
    const struct pqc_cert *c = &ch->certs[i];
    if (!key_is_cnsa1(c))
      miss(p, i == 0 ? "P-384 or RSA-3072 server key" : "P-384 or RSA-3072 CA keys");
    if (signature_matters(ch, i) && c->sig_hash_bits != 384)
      miss(p, "SHA-384 certificate signatures");
    if (!c->usage_ok)
      miss(p, "certificate key usage as in the CNSA profile");
  }
  if (!ch->certs[0].has_revocation)
    miss(p, "a CRL or OCSP address in the certificate");
}

static void assess_cnsa1(const struct pqc_facts *f, struct pqc_profile *p) {
  const struct pqc_session *sessions[2] = {f->tls13 ? &f->cnsa1_tls13 : NULL, f->tls12 ? &f->cnsa1_tls12 : NULL};

  assess_cnsa_common(f, p);
  if (!f->tls13 && !f->tls12)
    miss(p, "TLSv1.3 or TLSv1.2");
  if (f->n_chains == 0) {
    no_certificate_seen(p);
    return;
  }
  for (int i = 0; i < 2; i++)
    if (sessions[i]) {
      assess_cnsa1_session(sessions[i], i == 0, p);
      if (sessions[i]->connected)
        assess_cnsa1_chain(&f->chains[sessions[i]->chain], p);
    }
  for (int i = 0; i < 2; i++)
    if (sessions[i] && sessions[i]->connected)
      chain_seen(p, &f->chains[sessions[i]->chain]);
    else if (sessions[i])
      session_seen(p, sessions[i]);
}

/* draft-becker-cnsa2-tls-profile for the connection, draft-jenkins-cnsa2-pkix-profile for the certificates. */
static void assess_cnsa2(const struct pqc_facts *f, struct pqc_profile *p) {
  const struct pqc_session *s = &f->cnsa2;

  if (!f->tls13)
    miss(p, "TLSv1.3");
  if (!has_group(f, GROUP_MLKEM1024))
    miss(p, "pure ML-KEM-1024 key exchange");
  else if (s->connected && s->group != GROUP_MLKEM1024)
    miss(p, "ML-KEM-1024 preferred");
  if (s->connected && s->cipher != 0x1302)
    miss(p, "AES-256-GCM preferred");

  if (f->n_chains > 0 && !s->connected && !s->unanswered)
    miss(p, "ML-DSA-87 certificate chain");
  else if (s->connected) {
    const struct pqc_chain *ch = &f->chains[s->chain];
    int usage_ok = ch->certs[0].eku_ok;
    for (int i = 0; i < ch->n_certs; i++)
      usage_ok &= ch->certs[i].usage_ok;
    if (!chain_is_mldsa87(ch))
      miss(p, "ML-DSA-87 certificate chain");
    else { /* Only worth mentioning once the algorithms are right. */
      if (!usage_ok)
        miss(p, "certificate key usage as in the CNSA profile");
      if (!ch->certs[0].has_revocation)
        miss(p, "a CRL or OCSP address in the certificate");
    }
  }

  assess_cnsa_common(f, p);
  if (f->tls12 && f->n_chains > 0) { /* "Servers [...] that also support TLS 1.2 [...] MUST continue to comply" with RFC 9151. */
    struct pqc_profile tls12 = {PQC_YES, ""};
    assess_cnsa1_session(&f->cnsa1_tls12, 0, &tls12);
    if (f->cnsa1_tls12.connected)
      assess_cnsa1_chain(&f->chains[f->cnsa1_tls12.chain], &tls12);
    if (tls12.result == PQC_NO)
      miss(p, "TLSv1.2 disabled or limited to CNSA 1.0");
  }

  if (f->n_chains == 0)
    no_certificate_seen(p);
  else if (s->connected)
    chain_seen(p, &f->chains[s->chain]);
  session_seen(p, s);
  if (f->tls12)
    session_seen(p, &f->cnsa1_tls12);
}

/* The guidance profiles, in the order they are printed. */
static const struct {
  const char *id, *name;
  size_t offset;
} profile_ids[] = {
  {"ncsc-pq-tls13", "NCSC post-quantum TLS key exchange", offsetof(struct pqc_report, ncsc)},
  {"eu-acm-3.0", "EU, BSI and ANSSI hybrid key exchange", offsetof(struct pqc_report, eu_kex)},
  {"asd-ism-2030", "Australia's ISM after 2030", offsetof(struct pqc_report, asd2030)},
  {"nist-key-establishment", "NIST post-quantum key exchange (FIPS 203)", offsetof(struct pqc_report, nist_kex)},
  {"nist-signatures", "NIST post-quantum signatures (FIPS 204/205)", offsetof(struct pqc_report, nist_sig)},
  {"chrome-2027-03-15", "Chrome from 15 March 2027 (no P-256 CA)", offsetof(struct pqc_report, chrome2027)},
  {"cnsa-1.0", "NSA CNSA 1.0 (interim, classical)", offsetof(struct pqc_report, cnsa1)},
  {"cnsa-2.0", "NSA CNSA 2.0 (National Security Systems)", offsetof(struct pqc_report, cnsa2)},
};

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

int pqc_profile_count(void) {
  return (int)COUNT(profile_ids);
}

const char *pqc_profile_id(int i) {
  return i >= 0 && i < pqc_profile_count() ? profile_ids[i].id : NULL;
}

const char *pqc_profile_name(int i) {
  return i >= 0 && i < pqc_profile_count() ? profile_ids[i].name : NULL;
}

const struct pqc_profile *pqc_profile_result(const struct pqc_report *rep, int i) {
  return i >= 0 && i < pqc_profile_count() ? (const struct pqc_profile *)((const char *)rep + profile_ids[i].offset) : NULL;
}

static int profile_index(const char *id) {
  for (int i = 0; i < pqc_profile_count(); i++)
    if (strcmp(id, profile_ids[i].id) == 0)
      return i;
  return -1;
}

/* Deadlines, by rulebook.  The first is the default: NIST's applies everywhere and matches what clients can use today. */
static const struct pqc_policy policies[] = {
  {"nist", "NIST IR 8547", "NIST IR 8547",
   {{"nist-key-establishment", "by the end of 2035", (time_t)2082758400}, {"nist-signatures", "by the end of 2035", (time_t)2082758400}}},
  {"us-federal", "US federal systems (EO 14412)", "Executive Order 14412",
   {{"nist-key-establishment", "by 31 December 2030", (time_t)1924992000}, {"nist-signatures", "by 31 December 2031", (time_t)1956528000}}},
  {"cnsa2", "NSA CNSA 2.0", SRC_FAQ,
   {{"cnsa-2.0", "for new National Security Systems from 1 January 2027", (time_t)1798761600}, {NULL, NULL, 0}}},
  {"uk-ncsc", "UK NCSC migration timeline", "NCSC, Timelines for migration to post-quantum cryptography",
   {{"ncsc-pq-tls13", "by 2031 for the highest-priority systems", (time_t)1956528000}, {NULL, NULL, 0}}},
  {"eu", "EU coordinated roadmap", "EU Coordinated Implementation Roadmap for the transition to PQC",
   {{"eu-acm-3.0", "by the end of 2030 for high-risk systems", (time_t)1924992000}, {NULL, NULL, 0}}},
  {"asd", "Australian ISM", "ASD ISM",
   {{"asd-ism-2030", "by the end of 2030", (time_t)1924992000}, {NULL, NULL, 0}}},
  {"chrome", "Chrome Root Program", SRC_CHROME,
   {{"chrome-2027-03-15", "before 15 March 2027", PQC_CHROME_P256_DEADLINE}, {NULL, NULL, 0}}},
};

const struct pqc_policy *pqc_policy_lookup(const char *id) {
  for (size_t i = 0; i < COUNT(policies); i++)
    if (strcmp(id, policies[i].id) == 0)
      return &policies[i];
  return NULL;
}

const struct pqc_policy *pqc_policy_default(void) {
  return &policies[0];
}

/* The policy ids, comma-separated, for help and error messages. */
const char *pqc_policy_ids(void) {
  static char ids[128];
  if (ids[0] == '\0')
    for (size_t i = 0; i < COUNT(policies); i++) {
      size_t len = strlen(ids);
      snprintf(ids + len, sizeof(ids) - len, "%s%s", i ? ", " : "", policies[i].id);
    }
  return ids;
}

/* How far the server is from the deadlines of the policy.  A missed deadline is a FAIL, one within a year a WARN. */
static void assess_policy(const struct pqc_facts *f, struct pqc_report *rep) {
  const struct pqc_policy *pol = f->policy ? f->policy : pqc_policy_default();
  char met[256] = "";

  rep->policy = pol;
  for (int i = 0; i < PQC_POLICY_RULES && pol->rules[i].profile; i++) {
    const struct pqc_policy_rule *r = &pol->rules[i];
    int k = profile_index(r->profile);
    const struct pqc_profile *p = pqc_profile_result(rep, k);
    time_t left = r->overdue_at - f->now;
    long days = (long)(left >= 0 ? (left + DAY - 1) / DAY : left / DAY);
    rep->policy_days[i] = days;
    if (p == NULL)
      continue;
    if (p->result == PQC_YES) {
      size_t len = strlen(met);
      snprintf(met + len, sizeof(met) - len, "%s%s", len ? "; " : "", profile_ids[k].name);
    } else if (p->result == PQC_UNKNOWN)
      add(rep, "policy-deadline", PQC_INFO, "Fix what made the result unknown, then scan again.", pol->source,
          "%s deadline for '%s' (%s): whether it is met could not be checked", pol->name, profile_ids[k].name, r->when);
    else if (days <= 0)
      add(rep, "policy-deadline", PQC_FAIL, "Overdue. See what is missing under 'Meets published guidance'.", pol->source,
          "%s deadline for '%s' (%s) has passed and it is not met (%ld days overdue)", pol->name, profile_ids[k].name, r->when, -days);
    else
      add(rep, "policy-deadline", days <= 365 ? PQC_WARN : PQC_INFO, "Plan the change. See what is missing under 'Meets published guidance'.", pol->source,
          "%s deadline for '%s' (%s) is not met yet (%ld days left)", pol->name, profile_ids[k].name, r->when, days);
  }
  int unmet = 0;
  for (int i = 0; i < rep->n_findings; i++)
    unmet |= strcmp(rep->findings[i].id, "policy-deadline") == 0;
  if (!unmet)
    add(rep, "policy-deadline", PQC_PASS, NULL, NULL, "Every %s deadline is met (%s)", pol->name, met);
}

void pqc_assess(const struct pqc_facts *f, struct pqc_report *rep) {
  memset(rep, 0, sizeof(*rep));
  rep->ncsc.result = rep->eu_kex.result = rep->asd2030.result = rep->nist_kex.result = rep->nist_sig.result = rep->chrome2027.result = rep->cnsa1.result = rep->cnsa2.result = PQC_YES;

  assess_reachability(f, rep);
  assess_protocols(f, rep);
  assess_unproven(f, rep);
  int has_pq_kex = assess_key_exchange(f, rep);
  assess_software(f, rep, has_pq_kex);
  assess_weak_today(f, rep);
  assess_weak_algorithms(f, rep);
  assess_tls12(f, rep);
  assess_certificates(f, rep);
  assess_lifetime(f, rep);
  assess_share_checks(f, rep);
  assess_origin(f, rep);
  assess_quic(f, rep);
  assess_ncsc(f, rep);
  assess_eu(f, rep);
  assess_asd(f, &rep->asd2030);
  assess_nist(f, rep);
  assess_cnsa1(f, &rep->cnsa1);
  assess_cnsa2(f, &rep->cnsa2);

  if (rep->cnsa2.result == PQC_YES && (f->tls12 || f->n_groups > 1))
    add(rep, "cnsa2-only", PQC_INFO, "Fine during the transition. NSA wants CNSA 2.0 only as products mature, and mandates its use by 31 December 2031.", SRC_FAQ,
        "CNSA 2.0 is preferred, but other algorithms are still accepted");

  if (!is_inconclusive(f))
    assess_policy(f, rep);

  /* A server with only post-quantum certificates deliberately does not speak to browsers. */
  int pq_only = f->n_chains > 0 && f->browser_group == 0;
  for (int i = 0; i < f->n_chains; i++)
    pq_only &= chain_is_pq(&f->chains[i]);
  if (pq_only)
    for (int i = 0; i < rep->n_findings; i++)
      if (strcmp(rep->findings[i].id, "pq-key-exchange") == 0 && rep->findings[i].severity == PQC_FAIL) {
        rep->findings[i].severity = PQC_INFO;
        rep->findings[i].action = "Expected on a system with only post-quantum certificates. Add X25519MLKEM768 only if browsers must connect.";
        rep->findings[i].source = NULL;
      }

  int failed = 0;
  for (int i = 0; i < rep->n_findings; i++)
    failed |= rep->findings[i].severity == PQC_FAIL;

  /* Post-quantum authentication only counts if the chain verifies: a server can send any self-signed ML-DSA chain. */
  int full = 0;
  for (int i = 0; i < f->n_chains; i++)
    full |= chain_is_pq(&f->chains[i]) && f->chains[i].trusted && f->chains[i].verify_error[0] == '\0';

  if (is_inconclusive(f)) {
    struct pqc_profile *profiles[] = {&rep->ncsc, &rep->eu_kex, &rep->asd2030, &rep->nist_kex, &rep->nist_sig, &rep->cnsa1, &rep->cnsa2};
    for (size_t i = 0; i < sizeof(profiles) / sizeof(profiles[0]); i++)
      if (profiles[i]->result == PQC_NO) {
        profiles[i]->result = PQC_UNKNOWN;
        snprintf(profiles[i]->missing, sizeof(profiles[i]->missing), "%s", f->unanswered ? "the server stopped answering" : "no connection could be made");
      }
    rep->verdict = PQC_INCONCLUSIVE;
  } else if (!has_pq_kex)
    rep->verdict = PQC_NOT_READY;
  else if (failed)
    rep->verdict = PQC_ACTION_REQUIRED;
  else if (f->n_chains == 0 || f->browser_chain_lost)
    rep->verdict = PQC_INCONCLUSIVE;
  else
    rep->verdict = full ? PQC_FULL : PQC_KEX_READY;
}

/* Every id that add() is called with, and what it is about.  tests/test_pqc.c checks that none is missing. */
static const struct {
  const char *id, *title;
} findings_known[] = {
  {"broken-ciphers", "Broken cipher suites accepted"},
  {"certificate-lifetime", "Certificate lifetime and renewal"},
  {"hybrid-share-validation", "Malformed hybrid key shares not rejected"},
  {"origin-pq-key-exchange", "No post-quantum key exchange on the origin server"},
  {"policy-deadline", "Policy deadline not met"},
  {"browser-offer-fails", "A browser's post-quantum offer fails"},
  {"certificate", "No certificate could be read"},
  {"chain-invalid", "Certificate chain does not verify"},
  {"classical-fallback", "Classical key exchange still accepted"},
  {"cnsa2-only", "CNSA 2.0 preferred but not required"},
  {"extended-master-secret", "TLSv1.2 without Extended Master Secret"},
  {"hrr-upgrade", "No retry with the hybrid group"},
  {"incomplete", "Some tests got no answer"},
  {"leaf-key", "Server key below the CNSA 1.0 baseline"},
  {"legacy-protocols", "SSLv3 to TLSv1.1 enabled"},
  {"mixed-addresses", "Addresses of one name configured differently"},
  {"nist-unapproved", "Algorithms not approved by NIST"},
  {"nothing-negotiated", "No protocol version negotiated"},
  {"obsolete-key-exchange", "RSA or DHE key exchange on TLSv1.2"},
  {"obsolete-kyber", "Pre-standard Kyber accepted"},
  {"old-openssl", "OpenSSL too old for ML-KEM"},
  {"p256-ca", "P-256 CA key (Chrome, 15 March 2027)"},
  {"p256-ca-alternate", "P-256 CA key in an alternate chain"},
  {"platform", "Hosting platform"},
  {"pq-auth-only", "Only ML-DSA certificates, so browsers are refused"},
  {"pq-authentication", "Certificates are not post-quantum"},
  {"pq-group-unproven", "Post-quantum group claimed, but no handshake completes"},
  {"pq-key-exchange", "No post-quantum key exchange for browsers"},
  {"pq-preference", "Server doesn't prefer post-quantum key exchange"},
  {"tls12", "TLSv1.2 enabled"},
  {"tls12-p384", "TLSv1.2 does not prefer P-384"},
  {"tls13", "TLSv1.3 not enabled"},
  {"weak-certificate", "Weak certificate signature or key"},
  {"weak-groups", "Weak key exchange groups accepted"},
  {"ssh-classical-fallback", "SSH classical key exchange still offered"},
  {"ssh-pq-host-key", "SSH host keys are not post-quantum"},
  {"ssh-pq-host-key-unproven", "SSH post-quantum host key does not verify"},
  {"ssh-pq-key-exchange", "No standard post-quantum SSH key exchange"},
  {"ssh-software", "OpenSSH too old for ML-KEM"},
  {"ssh-weak-host-key", "SSH host keys with SHA-1 or DSA"},
  {"quic-pq-key-exchange", "HTTP/3 (QUIC) key exchange is not post-quantum"},
  {"ssh-pq-kex-unproven", "SSH post-quantum key exchange offered, but no exchange completes"},
  {"ssh-weak-key-exchange", "SSH key exchange with SHA-1 or a small group"},
  {"ike-no-proposal", "IKEv2 responder accepted no proposal"},
  {"ike-pq-key-exchange", "No post-quantum IKEv2 key exchange"},
  {"ike-pq-kex-unproven", "IKEv2 ML-KEM key exchange does not complete"},
};


/* A short title for a finding id, or NULL if there is no such finding. */
const char *pqc_finding_title(const char *id) {
  for (size_t i = 0; i < COUNT(findings_known); i++)
    if (strcmp(id, findings_known[i].id) == 0)
      return findings_known[i].title;
  return NULL;
}

int pqc_finding_id_known(const char *id) {
  return pqc_finding_title(id) != NULL;
}

/* Parses a comma-separated list of conditions.  Returns 1, or 0 with a message in 'err'. */
int pqc_gate_parse(const char *spec, struct pqc_gate *gate, char *err, size_t len) {
  static const struct {
    const char *name;
    unsigned verdicts;
  } verdicts[] = {
    {"not-ready", 1u << PQC_NOT_READY},
    {"action-required", 1u << PQC_NOT_READY | 1u << PQC_ACTION_REQUIRED},
    {"not-post-quantum", 1u << PQC_INCONCLUSIVE | 1u << PQC_NOT_READY | 1u << PQC_ACTION_REQUIRED | 1u << PQC_KEX_READY},
    {"inconclusive", 1u << PQC_INCONCLUSIVE},
  };
  char word[64];

  memset(gate, 0, sizeof(*gate));
  gate->min_severity = -1;
  for (const char *p = spec;; p++) {
    size_t n = strcspn(p, ",");
    if (n == 0 || n >= sizeof(word)) {
      snprintf(err, len, "--fail-on needs a comma-separated list of conditions");
      return 0;
    }
    memcpy(word, p, n);
    word[n] = '\0';

    int found = 0;
    for (size_t i = 0; i < COUNT(verdicts) && !found; i++)
      if (strcmp(word, verdicts[i].name) == 0) {
        gate->verdicts |= verdicts[i].verdicts;
        found = 1;
      }
    if (!found && strcmp(word, "unreachable") == 0)
      found = gate->unreachable = 1;
    if (!found && strcmp(word, "overdue") == 0)
      found = gate->overdue = 1;
    if (!found && strcmp(word, "regressed") == 0)
      found = gate->regressed = 1;
    if (!found && strcmp(word, "removed") == 0)
      found = gate->removed = 1;
    if (!found && (strcmp(word, "fail") == 0 || strcmp(word, "warn") == 0)) {
      int sev = word[0] == 'f' ? PQC_FAIL : PQC_WARN;
      if (gate->min_severity < 0 || sev < gate->min_severity)
        gate->min_severity = sev;
      found = 1;
    }
    for (size_t i = 0; i < COUNT(profile_ids) && !found; i++)
      if (strcmp(word, profile_ids[i].id) == 0 && gate->n_profiles < PQC_GATE_MAX) {
        gate->profiles[gate->n_profiles++] = profile_ids[i].id;
        found = 1;
      }
    for (size_t i = 0; i < COUNT(findings_known) && !found; i++)
      if (strcmp(word, findings_known[i].id) == 0 && gate->n_findings < PQC_GATE_MAX) {
        gate->findings[gate->n_findings++] = findings_known[i].id;
        found = 1;
      }
    if (!found) {
      snprintf(err, len, "--fail-on: unknown condition '%s'", word);
      return 0;
    }

    p += n;
    if (*p == '\0')
      return 1;
  }
}

/* Whether any condition is about the post-quantum assessment, so that --pqc is needed. */
int pqc_gate_needs_pqc(const struct pqc_gate *gate) {
  return gate->verdicts != 0 || gate->min_severity >= 0 || gate->n_profiles > 0 || gate->n_findings > 0 || gate->overdue;
}

/* Adds "<what><suffix>" to a comma-separated list. */
static void append(char *why, size_t len, const char *what, const char *suffix) {
  size_t used = strlen(why);
  if (used < len)
    snprintf(why + used, len - used, "%s%s%s", used ? ", " : "", what, suffix);
}

/* Returns 1 if the report meets a condition, and lists the conditions met in 'why'. */
int pqc_gate_check(const struct pqc_gate *gate, const struct pqc_report *rep, char *why, size_t len) {
  why[0] = '\0';
  if (gate->verdicts & (1u << rep->verdict))
    append(why, len, "verdict ", pqc_verdict_id(rep->verdict));

  for (int i = 0; i < gate->n_profiles; i++)
    for (size_t j = 0; j < COUNT(profile_ids); j++)
      if (strcmp(gate->profiles[i], profile_ids[j].id) == 0) {
        const struct pqc_profile *p = (const struct pqc_profile *)((const char *)rep + profile_ids[j].offset);
        if (p->result != PQC_YES) /* An unknown result is not a pass. */
          append(why, len, profile_ids[j].id, " not met");
      }

  for (int i = 0; i < rep->n_findings; i++) {
    const struct pqc_finding *f = &rep->findings[i];
    int listed = 0;
    for (int j = 0; j < gate->n_findings; j++)
      listed |= strcmp(f->id, gate->findings[j]) == 0;
    /* A listed id fails whenever it is reported as more than a pass: some, such as pq-authentication, are only INFO. */
    if ((listed && f->severity != PQC_PASS) || (gate->min_severity >= 0 && (int)f->severity >= gate->min_severity))
      append(why, len, f->id, "");
    else if (gate->overdue && f->severity == PQC_FAIL && strcmp(f->id, "policy-deadline") == 0)
      append(why, len, "overdue under ", rep->policy ? rep->policy->id : "the policy");
  }
  return why[0] != '\0';
}

/* SSH.  Names are from the IANA SSH registry (December 2026) and OpenSSH's own. */

/* Reads one name-list.  Returns 0 if the packet is malformed.  Names are printable ASCII (RFC 4251, section 6);
   anything else becomes '?', so that a server can't make the whole list unreadable, or hide in it. */
static int ssh_name_list(const unsigned char *p, size_t len, size_t *pos, char *out, size_t out_len) {
  if (len - *pos < 4)
    return 0;
  size_t n = (size_t)p[*pos] << 24 | (size_t)p[*pos + 1] << 16 | (size_t)p[*pos + 2] << 8 | p[*pos + 3];
  *pos += 4;
  if (n > len - *pos)
    return 0;
  if (out != NULL) {
    if (n >= out_len) /* Can't happen: the lists hold a whole packet. */
      return 0;
    for (size_t i = 0; i < n; i++)
      out[i] = p[*pos + i] < 0x21 || p[*pos + i] > 0x7e ? '?' : (char)p[*pos + i];
    out[n] = '\0';
  }
  *pos += n;
  return 1;
}

/* Reads an SSH string (RFC 4251, section 5) at *pos.  Returns false if it runs past the end. */
int pqc_ssh_get_string(const unsigned char *p, size_t len, size_t *pos, const unsigned char **out, size_t *out_len) {
  if (*pos > len || len - *pos < 4)
    return 0;
  size_t n = (size_t)p[*pos] << 24 | (size_t)p[*pos + 1] << 16 | (size_t)p[*pos + 2] << 8 | p[*pos + 3];
  if (n > len - *pos - 4)
    return 0;
  *out = p + *pos + 4;
  *out_len = n;
  *pos += 4 + n;
  return 1;
}

/* Parses SSH_MSG_KEX_ECDH_REPLY: the host key, the server's key exchange value, and the signature, whose algorithm
   name must be printable.  The input is untrusted; nothing may follow the signature. */
int pqc_ssh_parse_kex_reply(const unsigned char *p, size_t len, struct pqc_ssh_kex_reply *out) {
  struct pqc_ssh_kex_reply r;
  const unsigned char *blob, *name;
  size_t pos = 1, blob_len, name_len, blob_pos = 0;

  memset(&r, 0, sizeof(r));
  if (len < 1 || p[0] != 31 || !pqc_ssh_get_string(p, len, &pos, &r.host_key, &r.host_key_len) ||
      !pqc_ssh_get_string(p, len, &pos, &r.server_value, &r.server_value_len) || !pqc_ssh_get_string(p, len, &pos, &blob, &blob_len) ||
      pos != len || !pqc_ssh_get_string(blob, blob_len, &blob_pos, &name, &name_len) ||
      !pqc_ssh_get_string(blob, blob_len, &blob_pos, &r.sig, &r.sig_len) || blob_pos != blob_len ||
      name_len == 0 || name_len >= sizeof(r.sig_alg))
    return 0;
  for (size_t i = 0; i < name_len; i++)
    if (name[i] < 0x21 || name[i] > 0x7e)
      return 0;
  memcpy(r.sig_alg, name, name_len);
  *out = r;
  return 1;
}

/* Parses the payload of SSH_MSG_KEXINIT (RFC 4253, section 7.1).  The input is untrusted. */
int pqc_ssh_parse_kexinit(const unsigned char *p, size_t len, struct pqc_ssh *out) {
  size_t pos = 17; /* Message number and cookie. */
  if (len < pos || p[0] != 20)
    return 0;
  if (!ssh_name_list(p, len, &pos, out->kex, sizeof(out->kex)) ||
      !ssh_name_list(p, len, &pos, out->host_keys, sizeof(out->host_keys)) ||
      !ssh_name_list(p, len, &pos, NULL, 0) ||
      !ssh_name_list(p, len, &pos, out->ciphers, sizeof(out->ciphers)) ||
      !ssh_name_list(p, len, &pos, NULL, 0) ||
      !ssh_name_list(p, len, &pos, out->macs, sizeof(out->macs)))
    return 0;
  for (int i = 0; i < 4; i++) /* Compression and languages. */
    if (!ssh_name_list(p, len, &pos, NULL, 0))
      return 0;
  return len - pos >= 5; /* first_kex_packet_follows and the reserved uint32. */
}

enum ssh_kind { SSH_CLASSICAL, SSH_WEAK, SSH_MLKEM, SSH_MLKEM_DRAFT, SSH_SNTRUP, SSH_PQ_SIG, SSH_IGNORED };

static enum ssh_kind ssh_kex_kind(const char *name) {
  static const char *const mlkem[] = {"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"}; /* RFC 10042 */
  static const char *const mlkem_draft[] = {"mlkem512-sha256", "mlkem768-sha256", "mlkem1024-sha384"};               /* draft-harrison-mlkem-ssh */
  static const char *const weak[] = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "rsa1024-sha1"};
  for (size_t i = 0; i < COUNT(mlkem); i++)
    if (strcmp(name, mlkem[i]) == 0)
      return SSH_MLKEM;
  for (size_t i = 0; i < COUNT(mlkem_draft); i++)
    if (strcmp(name, mlkem_draft[i]) == 0)
      return SSH_MLKEM_DRAFT;
  if (strcmp(name, "sntrup761x25519-sha512") == 0 || strcmp(name, "sntrup761x25519-sha512@openssh.com") == 0) /* RFC 9941 */
    return SSH_SNTRUP;
  for (size_t i = 0; i < COUNT(weak); i++)
    if (strcmp(name, weak[i]) == 0)
      return SSH_WEAK;
  if (strncmp(name, "gss-", 4) == 0 && strstr(name, "-sha1-") != NULL)
    return SSH_WEAK;
  if (strncmp(name, "ext-info-", 9) == 0 || strncmp(name, "kex-strict-", 11) == 0)
    return SSH_IGNORED; /* Extension markers, not key exchange. */
  return SSH_CLASSICAL;
}

static enum ssh_kind ssh_host_key_kind(const char *name) {
  /* ML-DSA and composites, from Internet-Drafts.  Exact names only: anything else is not counted as post-quantum. */
  static const char *const pq[] = {"ssh-mldsa-44", "ssh-mldsa-65", "ssh-mldsa-87", PQC_SSH_PROVED_HOST_KEY, PQC_SSH_PROVED_HOST_KEY_OLD, "ssh-mldsa87-p384"};
  for (size_t i = 0; i < COUNT(pq); i++)
    if (strcmp(name, pq[i]) == 0)
      return SSH_PQ_SIG;
  if (strcmp(name, "ssh-rsa") == 0 || strcmp(name, "ssh-dss") == 0) /* SHA-1, or DSA. */
    return SSH_WEAK;
  return SSH_CLASSICAL;
}

/* Calls back for each name in a comma-separated list. */
static void ssh_each(const char *list, enum ssh_kind (*kind)(const char *), enum ssh_kind want, char *out, size_t out_len, int *count) {
  char name[128]; /* Names are at most 64 characters (RFC 4251, section 6); longer ones are not real algorithms. */
  for (const char *p = list; *p;) {
    size_t n = strcspn(p, ",");
    if (n > 0 && n < sizeof(name)) {
      memcpy(name, p, n);
      name[n] = '\0';
      if (kind(name) == want) {
        size_t used = strlen(out);
        if (used < out_len)
          snprintf(out + used, out_len - used, "%s%s", used ? " " : "", name);
        (*count)++;
      }
    }
    p += n;
    if (*p == ',')
      p++;
  }
}

/* "SSH-2.0-OpenSSH_9.6p1 Ubuntu" gives 9 and 6. */
static int openssh_version(const char *banner, int *major, int *minor) {
  const char *v = strstr(banner, "OpenSSH_");
  if (v == NULL || !isdigit((unsigned char)v[8]))
    return 0;
  long m = strtol(v + 8, NULL, 10);
  const char *dot = strchr(v + 8, '.');
  long n = dot && isdigit((unsigned char)dot[1]) ? strtol(dot + 1, NULL, 10) : 0;
  *major = m > 1000 ? 1000 : (int)m; /* strtol saturates instead of overflowing. */
  *minor = n > 1000 ? 1000 : (int)n;
  return 1;
}

const char *const pqc_ssh_proved_kex[PQC_SSH_PROVED_KEX] = {"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"};

/* Whether a comma-separated list holds 'name'. */
static int ssh_list_has(const char *list, const char *name) {
  size_t len = strlen(name);
  for (const char *p = list; *p;) {
    size_t n = strcspn(p, ",");
    if (n == len && strncmp(p, name, n) == 0)
      return 1;
    p += n + (p[n] == ',');
  }
  return 0;
}

static int is_proved_host_key(const char *name, size_t len) {
  return (len == strlen(PQC_SSH_PROVED_HOST_KEY) && strncmp(name, PQC_SSH_PROVED_HOST_KEY, len) == 0) ||
         (len == strlen(PQC_SSH_PROVED_HOST_KEY_OLD) && strncmp(name, PQC_SSH_PROVED_HOST_KEY_OLD, len) == 0);
}

/* The name under which a server offers the host key that sslscan can check, or NULL.  A server that lists both names
   is checked with the current one, and the result counts for both. */
const char *pqc_ssh_proved_host_key(const char *host_keys) {
  return ssh_list_has(host_keys, PQC_SSH_PROVED_HOST_KEY) ? PQC_SSH_PROVED_HOST_KEY :
         ssh_list_has(host_keys, PQC_SSH_PROVED_HOST_KEY_OLD) ? PQC_SSH_PROVED_HOST_KEY_OLD : NULL;
}

void pqc_ssh_assess(const struct pqc_ssh *ssh, struct pqc_report *rep) {
  char mlkem[512] = "", draft[256] = "", sntrup[256] = "", classical[1024] = "", weak[512] = "", pq_keys[256] = "", weak_keys[256] = "";
  int n_mlkem = 0, n_draft = 0, n_sntrup = 0, n_classical = 0, n_weak = 0, n_pq_keys = 0, n_weak_keys = 0, major, minor;

  memset(rep, 0, sizeof(*rep));
  /* A key exchange that is offered but doesn't complete doesn't count. */
  char failed[3 * 64] = "", failed_why[3 * 200] = "";
  int n_failed = 0, failed_i = -1, proven = -1;
  for (int i = 0; i < PQC_SSH_PROVED_KEX; i++) {
    const struct pqc_ssh_proof_result *r = &ssh->proofs[i];
    if (r->result == PQC_SSH_PROOF_FAILED && ssh_list_has(ssh->kex, pqc_ssh_proved_kex[i])) {
      size_t used = strlen(failed), used_why = strlen(failed_why);
      snprintf(failed + used, sizeof(failed) - used, "%s%s", n_failed ? ", " : "", pqc_ssh_proved_kex[i]);
      snprintf(failed_why + used_why, sizeof(failed_why) - used_why, "%s%s (%s)", n_failed ? ", " : "", pqc_ssh_proved_kex[i], r->error);
      n_failed++;
      failed_i = i;
    } else if (r->result == PQC_SSH_PROOF_PROVEN && proven < 0 && ssh_list_has(ssh->kex, pqc_ssh_proved_kex[i]))
      proven = i;
  }
  const char *kex = ssh->kex;
  char *without = NULL;
  if (n_failed > 0 && (without = malloc(strlen(ssh->kex) + 1)) != NULL) {
    without[0] = '\0';
    for (const char *p = ssh->kex; *p;) {
      size_t n = strcspn(p, ",");
      int drop = 0;
      for (int i = 0; i < PQC_SSH_PROVED_KEX; i++)
        if (ssh->proofs[i].result == PQC_SSH_PROOF_FAILED && n == strlen(pqc_ssh_proved_kex[i]) && strncmp(p, pqc_ssh_proved_kex[i], n) == 0)
          drop = 1;
      if (!drop) {
        if (without[0])
          strcat(without, ",");
        strncat(without, p, n);
      }
      p += n + (p[n] == ',');
    }
    kex = without;
  }
  ssh_each(kex, ssh_kex_kind, SSH_MLKEM, mlkem, sizeof(mlkem), &n_mlkem);
  ssh_each(kex, ssh_kex_kind, SSH_MLKEM_DRAFT, draft, sizeof(draft), &n_draft);
  ssh_each(kex, ssh_kex_kind, SSH_SNTRUP, sntrup, sizeof(sntrup), &n_sntrup);
  ssh_each(kex, ssh_kex_kind, SSH_CLASSICAL, classical, sizeof(classical), &n_classical);
  ssh_each(kex, ssh_kex_kind, SSH_WEAK, weak, sizeof(weak), &n_weak);
  /* A post-quantum host key whose signature doesn't verify doesn't count either. */
  const char *proved_key = pqc_ssh_proved_host_key(ssh->host_keys);
  const int pq_key_failed = ssh->host_key_proof.result == PQC_SSH_PROOF_FAILED && proved_key != NULL;
  char *keys = pq_key_failed ? malloc(strlen(ssh->host_keys) + 1) : NULL;
  if (keys != NULL) {
    keys[0] = '\0';
    for (const char *p = ssh->host_keys; *p;) {
      size_t n = strcspn(p, ",");
      if (!is_proved_host_key(p, n)) {
        if (keys[0])
          strcat(keys, ",");
        strncat(keys, p, n);
      }
      p += n + (p[n] == ',');
    }
  }
  ssh_each(keys != NULL ? keys : ssh->host_keys, ssh_host_key_kind, SSH_PQ_SIG, pq_keys, sizeof(pq_keys), &n_pq_keys);
  if (pq_key_failed && keys == NULL) /* No memory to filter it: count nothing rather than too much. */
    n_pq_keys = 0, pq_keys[0] = '\0';
  free(keys);
  /* Whether every post-quantum host key offered is the one checked, so its result decides.  By name: a server can list
     one twice. */
  int pq_key_checked = n_pq_keys > 0;
  for (const char *p = pq_keys; *p;) {
    size_t n = strcspn(p, " ");
    if (!is_proved_host_key(p, n))
      pq_key_checked = 0;
    p += n + (p[n] == ' ');
  }
  ssh_each(ssh->host_keys, ssh_host_key_kind, SSH_WEAK, weak_keys, sizeof(weak_keys), &n_weak_keys);
  /* Whether any RFC 10042 key exchange left was not tried.  Decided by name, not by count: a server can list a name
     twice. */
  int untested = 0;
  for (int i = 0; i < PQC_SSH_PROVED_KEX; i++)
    if (ssh->proofs[i].result == PQC_SSH_PROOF_UNTESTED && ssh_list_has(kex, pqc_ssh_proved_kex[i]))
      untested = 1;
  free(without);
  int pq_kex = n_mlkem + n_draft + n_sntrup > 0;

  if (n_failed == 1)
    add(rep, "ssh-pq-kex-unproven", PQC_FAIL, "Check the SSH server and anything in front of it: clients that choose it can't connect, and it is not counted here.", "RFC 10042",
        "%s is offered, but no exchange with it completes, while a classical one does (%s)", failed, ssh->proofs[failed_i].error);
  else if (n_failed > 1)
    add(rep, "ssh-pq-kex-unproven", PQC_FAIL, "Check the SSH server and anything in front of it: clients that choose them can't connect, and they are not counted here.", "RFC 10042",
        "These are offered, but no exchange with them completes, while a classical one does: %s", failed_why);
  if (n_mlkem > 0 && proven >= 0)
    add(rep, "ssh-pq-key-exchange", PQC_PASS, NULL, NULL, "Post-quantum key exchange is offered: %s. A complete %s exchange was signed by the %s host key", mlkem,
        pqc_ssh_proved_kex[proven], ssh->proofs[proven].host_key);
  else if (n_mlkem > 0 && !untested) /* Each one left was tried, and none could be completed either way. */
    add(rep, "ssh-pq-key-exchange", PQC_WARN, "Scan again later. If it persists, check that the server completes key exchange for clients, and offers an ssh-ed25519, ECDSA or rsa-sha2 host key.", NULL,
        "Post-quantum key exchange is offered (%s), but no exchange with it could be completed to verify it", mlkem);
  else if (n_mlkem > 0)
    add(rep, "ssh-pq-key-exchange", PQC_PASS, NULL, NULL, "Post-quantum key exchange is offered: %s", mlkem);
  else if (n_draft > 0)
    add(rep, "ssh-pq-key-exchange", PQC_WARN, "Also enable mlkem768x25519-sha256 (RFC 10042), which current OpenSSH clients use.", "RFC 10042",
        "Only pure ML-KEM key exchange from an Internet-Draft is offered: %s", draft);
  else if (n_sntrup > 0)
    add(rep, "ssh-pq-key-exchange", PQC_WARN, "Also enable mlkem768x25519-sha256 (OpenSSH 9.9 or later): NIST doesn't approve sntrup761. No hurry if NIST rules don't apply to you.", "RFC 10042; NIST IR 8547",
        "Post-quantum key exchange is offered, but only with sntrup761, which is not a NIST algorithm: %s", sntrup);
  else
    add(rep, "ssh-pq-key-exchange", PQC_FAIL, "Enable mlkem768x25519-sha256. OpenSSH 9.9 or later supports it and 10.0 makes it the default; if you set KexAlgorithms yourself, add it there.", SRC_NSA2,
        "No post-quantum key exchange: recorded sessions are exposed to 'harvest now, decrypt later'");

  if (pq_kex && n_classical + n_weak > 0)
    add(rep, "ssh-classical-fallback", PQC_INFO, "Keep this while some clients lack post-quantum key exchange; remove it on systems where every client has it.", NULL,
        "Clients without post-quantum support can still connect using classical key exchange");
  if (n_weak > 0)
    add(rep, "ssh-weak-key-exchange", PQC_WARN, "Remove these from KexAlgorithms.", "RFC 9142",
        "Key exchange with SHA-1 or a 1024-bit group is offered: %s", weak);

  if (pq_key_failed)
    add(rep, "ssh-pq-host-key-unproven", PQC_FAIL, "Check the host key and the server's software: clients that choose it can't connect, and it is not counted here.",
        "draft-miller-sshm-mldsa44-ed25519-composite-sigs", "%s is offered, but its signature over a key exchange doesn't verify, while a classical host key's does (%s)",
        proved_key, ssh->host_key_proof.error);
  if (n_pq_keys > 0 && ssh->host_key_proof.result == PQC_SSH_PROOF_PROVEN && proved_key != NULL)
    add(rep, "ssh-pq-host-key", PQC_PASS, NULL, NULL, "A post-quantum host key is offered: %s. The %s key signed a complete key exchange", pq_keys, proved_key);
  else if (pq_key_checked && ssh->host_key_proof.result == PQC_SSH_PROOF_UNVERIFIED)
    add(rep, "ssh-pq-host-key", PQC_WARN, "Scan again later. If it persists, check that the server completes key exchange with this host key.", NULL,
        "A post-quantum host key is offered (%s), but no key exchange signed by it could be completed to verify it", pq_keys);
  else if (n_pq_keys > 0)
    add(rep, "ssh-pq-host-key", PQC_PASS, NULL, NULL, "A post-quantum host key is offered: %s", pq_keys);
  else
    add(rep, "ssh-pq-host-key", PQC_INFO, "No hurry: OpenSSH 10.6 and later can use an ssh-mldsa44-ed25519 host key (ssh-keygen -t mldsa44-ed25519), though its specification is still an Internet-Draft. Forged host keys only matter once a quantum computer exists, unlike recorded traffic.", NULL,
        "Host keys use classical signatures");
  if (n_weak_keys > 0)
    add(rep, "ssh-weak-host-key", PQC_WARN, "Remove these from HostKeyAlgorithms; use ssh-ed25519 or rsa-sha2-512.", "RFC 8332; RFC 9142",
        "Host key algorithms with SHA-1 or DSA are offered: %s", weak_keys);

  if (!pq_kex && openssh_version(ssh->banner, &major, &minor) && (major < 9 || (major == 9 && minor < 9)))
    add(rep, "ssh-software", PQC_INFO, "Upgrade OpenSSH: 9.9 adds mlkem768x25519-sha256 and 10.0 makes it the default. Some Linux distributions backport it into older versions, so check your vendor's packages too.", NULL,
        "The server says it is OpenSSH %d.%d, which has no ML-KEM key exchange", major, minor);

  rep->verdict = !pq_kex ? PQC_NOT_READY : n_pq_keys > 0 ? PQC_FULL : PQC_KEX_READY;
}

/* For output: what kind of algorithm an SSH name is. */
const char *pqc_ssh_kex_kind_id(const char *name) {
  static const char *const ids[] = {"classical", "weak", "mlkem", "mlkem-draft", "sntrup", "pq", "marker"};
  return ids[ssh_kex_kind(name)];
}

const char *pqc_ssh_host_key_kind_id(const char *name) {
  static const char *const ids[] = {"classical", "weak", "", "", "", "pq", ""};
  return ids[ssh_host_key_kind(name)];
}

/* TLS alert descriptions (RFC 8446, section 6). */
const char *pqc_tls_alert_name(int alert) {
  switch (alert) {
    case 10: return "unexpected_message";
    case 20: return "bad_record_mac";
    case 40: return "handshake_failure";
    case 47: return "illegal_parameter";
    case 50: return "decode_error";
    case 51: return "decrypt_error";
    case 70: return "protocol_version";
    case 71: return "insufficient_security";
    case 80: return "internal_error";
    case 109: return "missing_extension";
    case 110: return "unsupported_extension";
  }
  return "unknown";
}

/* IKEv2 transform names, by transform type (1 encryption, 2 PRF, 3 integrity, 4 and 6 to 12 key exchange). */
const char *pqc_ike_transform_name(int type, uint16_t id) {
  if (type == 1)
    switch (id) {
      case 2: return "DES";
      case 3: return "3DES";
      case 12: return "AES-CBC";
      case 13: return "AES-CTR";
      case 14: return "AES-CCM-8";
      case 15: return "AES-CCM-12";
      case 16: return "AES-CCM-16";
      case 18: return "AES-GCM-8";
      case 19: return "AES-GCM-12";
      case 20: return "AES-GCM-16";
      case 28: return "CHACHA20-POLY1305";
    }
  else if (type == 2)
    switch (id) {
      case 1: return "HMAC-MD5";
      case 2: return "HMAC-SHA1";
      case 4: return "AES128-XCBC";
      case 5: return "HMAC-SHA2-256";
      case 6: return "HMAC-SHA2-384";
      case 7: return "HMAC-SHA2-512";
      case 8: return "AES128-CMAC";
    }
  else if (type == 3)
    switch (id) {
      case 0: return "NONE";
      case 1: return "HMAC-MD5-96";
      case 2: return "HMAC-SHA1-96";
      case 12: return "HMAC-SHA2-256-128";
      case 13: return "HMAC-SHA2-384-192";
      case 14: return "HMAC-SHA2-512-256";
    }
  else if (type == 4 || (type >= 6 && type <= 12))
    switch (id) {
      case 0: return "NONE";
      case 1: return "MODP-768";
      case 2: return "MODP-1024";
      case 5: return "MODP-1536";
      case 14: return "MODP-2048";
      case 15: return "MODP-3072";
      case 16: return "MODP-4096";
      case 17: return "MODP-6144";
      case 18: return "MODP-8192";
      case 19: return "ECP-256";
      case 20: return "ECP-384";
      case 21: return "ECP-521";
      case 31: return "Curve25519";
      case 32: return "Curve448";
      case IKE_KE_MLKEM512: return "ML-KEM-512";
      case IKE_KE_MLKEM768: return "ML-KEM-768";
      case IKE_KE_MLKEM1024: return "ML-KEM-1024";
    }
  return "unknown";
}

static unsigned get16(const unsigned char *p) {
  return (unsigned)p[0] << 8 | p[1];
}

/* Reads the chosen proposal of an SA payload. */
static int ike_parse_sa(const unsigned char *p, size_t len, struct pqc_ike_reply *out) {
  /* Proposal: last (1), reserved (1), length (2), number (1), protocol (1), SPI size (1), transforms (1), SPI. */
  if (len < 8 || get16(p + 2) < 8 || get16(p + 2) > len || p[5] != 1)
    return 0;
  size_t end = get16(p + 2), pos = 8 + (size_t)p[6];
  int n = p[7];
  if (pos > end)
    return 0;
  for (int i = 0; i < n; i++) {
    /* Transform: last (1), reserved (1), length (2), type (1), reserved (1), id (2), attributes. */
    if (pos + 8 > end)
      return 0;
    size_t t_len = get16(p + pos + 2);
    if (t_len < 8 || pos + t_len > end)
      return 0;
    int type = p[pos + 4];
    uint16_t id = (uint16_t)get16(p + pos + 6);
    uint16_t bits = 0;
    for (size_t a = pos + 8; a < pos + t_len;) {
      if (a + 4 > pos + t_len)
        return 0;
      unsigned attr = get16(p + a);
      if (attr & 0x8000) { /* Type/value. */
        if ((attr & 0x7fff) == 14)
          bits = (uint16_t)get16(p + a + 2);
        a += 4;
      } else
        a += 4 + (size_t)get16(p + a + 2);
    }
    if (type == 1) {
      out->encr = id;
      out->encr_bits = bits;
    } else if (type == 2)
      out->prf = id;
    else if (type == 3)
      out->integ = id;
    else if (type == 4)
      out->ke = id;
    else if (type >= 6 && type < 6 + IKE_ADDKE_MAX)
      out->addke[type - 6] = id;
    pos += t_len;
  }
  out->has_sa = 1;
  return 1;
}

/* Parses an IKE_SA_INIT response to the request with initiator SPI 'spi'.  Returns 1 if it is one and well formed.  The input is untrusted. */
static int ike_parse(const unsigned char *m, size_t len, const unsigned char spi[8], struct pqc_ike_reply *out);

/* 'out' is only written when the whole message is well formed, so a bad datagram never leaves a half-read reply. */
int pqc_ike_parse_response(const unsigned char *m, size_t len, const unsigned char spi[8], struct pqc_ike_reply *out) {
  struct pqc_ike_reply reply;
  if (!ike_parse(m, len, spi, &reply))
    return 0;
  *out = reply;
  return 1;
}

static int ike_parse(const unsigned char *m, size_t len, const unsigned char spi[8], struct pqc_ike_reply *out) {
  memset(out, 0, sizeof(*out));
  /* Header: SPIs (16), next payload (1), version (1), exchange (1), flags (1), message ID (4), length (4). */
  if (m == NULL || len < 28 || memcmp(m, spi, 8) != 0 || (m[17] >> 4) != 2 || m[18] != 34 || !(m[19] & 0x20) ||
      m[20] | m[21] | m[22] | m[23])
    return 0;
  size_t end = (size_t)m[24] << 24 | (size_t)m[25] << 16 | (size_t)m[26] << 8 | m[27];
  if (end < 28 || end > len)
    return 0;

  memcpy(out->spi_r, m + 8, 8);
  int next = m[16];
  for (size_t pos = 28; next != 0;) {
    if (pos + 4 > end)
      return 0;
    size_t p_len = get16(m + pos + 2);
    if (p_len < 4 || pos + p_len > end)
      return 0;
    const unsigned char *body = m + pos + 4;
    size_t b_len = p_len - 4;
    if (next == 33 && !out->has_sa) { /* SA */
      if (!ike_parse_sa(body, b_len, out))
        return 0;
    } else if (next == 34 && out->ke_data_len == 0) { /* KE: group (2), reserved (2), data. */
      if (b_len < 5 || b_len - 4 > IKE_KE_DATA_MAX)
        return 0;
      out->ke_group = (uint16_t)get16(body);
      memcpy(out->ke_data, body + 4, b_len - 4);
      out->ke_data_len = b_len - 4;
    } else if (next == 40 && out->nonce_len == 0) { /* Nonce */
      if (b_len < 16 || b_len > IKE_NONCE_MAX)
        return 0;
      memcpy(out->nonce, body, b_len);
      out->nonce_len = b_len;
    } else if (next == 41) { /* Notify: protocol (1), SPI size (1), type (2), SPI, data. */
      if (b_len < 4 || 4 + (size_t)body[1] > b_len)
        return 0;
      unsigned type = get16(body + 2);
      const unsigned char *data = body + 4 + body[1];
      size_t d_len = b_len - 4 - body[1];
      if (type < 16384 && out->error == 0)
        out->error = (int)type;
      if (type == IKE_NOTIFY_INVALID_KE_PAYLOAD && d_len >= 2)
        out->invalid_ke_group = (uint16_t)get16(data);
      else if (type == IKE_NOTIFY_COOKIE && d_len >= 1 && d_len <= IKE_COOKIE_MAX) {
        memcpy(out->cookie, data, d_len);
        out->cookie_len = d_len;
      } else if (type == IKE_NOTIFY_INTERMEDIATE_EXCHANGE_SUPPORTED)
        out->intermediate = 1;
    }
    next = m[pos];
    pos += p_len;
  }
  return 1;
}

/* Finds the Encrypted payload (SK, RFC 7296 section 3.14) of a response to our request 'message_id' of type 'exchange'.  It
   must be the last payload, and it must hold at least a header.  Sets '*sk_pos' to its offset.  The input is untrusted:
   nothing is decrypted or authenticated here. */
int pqc_ike_find_encrypted(const unsigned char *m, size_t len, const unsigned char spi_i[8], const unsigned char spi_r[8],
                           int exchange, uint32_t message_id, size_t *sk_pos) {
  if (m == NULL || len < 28 || memcmp(m, spi_i, 8) != 0 || memcmp(m + 8, spi_r, 8) != 0 || (m[17] >> 4) != 2 || m[18] != exchange ||
      (m[19] & 0x28) != 0x20 /* A response, from the responder. */ ||
      ((uint32_t)m[20] << 24 | (uint32_t)m[21] << 16 | (uint32_t)m[22] << 8 | m[23]) != message_id)
    return 0;
  size_t end = (size_t)m[24] << 24 | (size_t)m[25] << 16 | (size_t)m[26] << 8 | m[27];
  if (end < 28 || end > len)
    return 0;
  int next = m[16];
  for (size_t pos = 28; next != 0;) {
    if (pos + 4 > end)
      return 0;
    size_t p_len = get16(m + pos + 2);
    if (p_len < 4 || pos + p_len > end)
      return 0;
    if (next == 46) {
      if (pos + p_len != end || p_len < 8)
        return 0;
      *sk_pos = pos;
      return 1;
    }
    next = m[pos];
    pos += p_len;
  }
  return 0;
}

/* Walks a chain of decrypted payloads that starts with type 'first', and finds the first payload of type 'type'.  Returns
   1 with its body, 0 if there is none, and -1 if the chain is malformed.  The input is untrusted. */
int pqc_ike_inner_payload(const unsigned char *p, size_t len, int first, int type, const unsigned char **body, size_t *body_len) {
  int next = first, found = 0;
  size_t pos = 0;
  while (next != 0) {
    if (pos + 4 > len)
      return -1;
    size_t p_len = get16(p + pos + 2);
    if (p_len < 4 || pos + p_len > len)
      return -1;
    if (next == type && !found) {
      *body = p + pos + 4;
      *body_len = p_len - 4;
      found = 1;
    }
    next = p[pos];
    pos += p_len;
  }
  return found;
}

static int ike_is_mlkem(uint16_t id) {
  return id == IKE_KE_MLKEM512 || id == IKE_KE_MLKEM768 || id == IKE_KE_MLKEM1024;
}

void pqc_ike_assess(const struct pqc_ike_reply *ike, struct pqc_report *rep) {
  static const char *const notify_names[] = {[7] = "INVALID_SYNTAX", [14] = "NO_PROPOSAL_CHOSEN", [17] = "INVALID_KE_PAYLOAD", [24] = "AUTHENTICATION_FAILED"};
  memset(rep, 0, sizeof(*rep));

  if (!ike->has_sa) {
    const char *action = "Check that the responder takes IKEv2 from this address. sslscan offers AES-GCM and AES-CBC with SHA-2, and Curve25519, NIST curves, MODP-2048 to 4096 and ML-KEM.";
    if (ike->error == IKE_NOTIFY_INVALID_KE_PAYLOAD)
      add(rep, "ike-no-proposal", PQC_WARN, action, NULL,
          "The IKEv2 responder asked for key exchange %s (%u), then gave no usable answer", pqc_ike_transform_name(4, ike->invalid_ke_group), ike->invalid_ke_group);
    else if (ike->error == 0 && ike->cookie_len)
      add(rep, "ike-no-proposal", PQC_WARN, "The responder may be under load or limiting new exchanges. Scan again later.", NULL,
          "The IKEv2 responder kept asking for a cookie and chose no proposal");
    else {
      const char *why = ike->error > 0 && ike->error < (int)COUNT(notify_names) && notify_names[ike->error] ? notify_names[ike->error] : "an error";
      add(rep, "ike-no-proposal", PQC_WARN, action, NULL,
          "The IKEv2 responder accepted none of the proposals (%s, notification %d)", why, ike->error);
    }
    rep->verdict = PQC_INCONCLUSIVE;
    return;
  }

  uint16_t mlkem = ike_is_mlkem(ike->ke) ? ike->ke : 0;
  int additional = 0;
  for (int i = 0; i < IKE_ADDKE_MAX; i++)
    if (ike_is_mlkem(ike->addke[i]) && ike->addke[i] > mlkem) {
      mlkem = ike->addke[i];
      additional = i + 1;
    }

  /* With --ike-prove, a responder that chooses ML-KEM but can't complete an exchange with it gets no credit for it. */
  if (mlkem && ike->proof == PQC_SSH_PROOF_FAILED) {
    add(rep, "ike-pq-kex-unproven", PQC_FAIL, "Check the VPN gateway and anything in front of it: the key exchange it chooses does not work, so it is not counted here.", SRC_IKE,
        "The IKEv2 responder chooses %s, but an exchange with it does not complete: %s", pqc_ike_transform_name(4, mlkem), ike->proof_error);
    mlkem = 0;
  }
  char how[96];
  if (additional)
    snprintf(how, sizeof(how), " as additional key exchange %d, after %s (RFC 9370)", additional, pqc_ike_transform_name(4, ike->ke));
  else
    snprintf(how, sizeof(how), " as its only key exchange");

  if (mlkem && ike->proof == PQC_SSH_PROOF_PROVEN)
    add(rep, "ike-pq-key-exchange", PQC_PASS, NULL, NULL, "IKEv2 negotiates %s%s. The responder's IKE_AUTH response was protected with keys from it",
        pqc_ike_transform_name(4, mlkem), how);
  else if (mlkem && ike->proof == PQC_SSH_PROOF_UNVERIFIED)
    add(rep, "ike-pq-key-exchange", PQC_WARN, "Scan again later. Some gateways don't answer an IKE_AUTH they can't match to a peer, so this may not be a fault.", NULL,
        "IKEv2 negotiates %s%s, but no protected IKE_AUTH response came to verify it (%s)", pqc_ike_transform_name(4, mlkem), how, ike->proof_error);
  else if (mlkem)
    add(rep, "ike-pq-key-exchange", PQC_PASS, NULL, NULL, "IKEv2 negotiates %s%s", pqc_ike_transform_name(4, mlkem), how);
  else
    add(rep, "ike-pq-key-exchange", PQC_FAIL, "Add ML-KEM as an additional key exchange (RFC 9370). With strongSwan 6 or later, for example: proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768.", SRC_IKE "; NSA PP-26-4956, action 2",
        "No ML-KEM key exchange: IPsec keys agreed today are exposed to 'harvest now, decrypt later'%s",
        ike->intermediate ? "" : ". The responder doesn't announce IKE_INTERMEDIATE, which additional key exchanges need");

  rep->verdict = mlkem ? PQC_KEX_READY : PQC_NOT_READY;
}
