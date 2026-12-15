/* Unit tests for the policy in pqc.c.  Run with `make check`. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../pqc.h"

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { failures++; fprintf(stderr, "%s:%d: FAILED: %s\n", __func__, __LINE__, #cond); } } while (0)

static const time_t NOW = 1796688000; /* 8 Dec 2026 */

static struct pqc_cert cert(const char *subject, enum pqc_key_type type, int bits, int hash, int self_signed) {
  struct pqc_cert c;
  memset(&c, 0, sizeof(c));
  snprintf(c.subject, sizeof(c.subject), "%s", subject);
  snprintf(c.key_name, sizeof(c.key_name), "type%d-%d", type, bits);
  c.key_type = type;
  c.key_bits = bits;
  c.is_nist_curve = type == PQC_KEY_EC;
  c.is_p256 = type == PQC_KEY_EC && bits == 256;
  c.sig_hash_bits = hash;
  c.sig_is_pq = type == PQC_KEY_MLDSA;
  if (c.sig_is_pq)
    snprintf(c.sig_name, sizeof(c.sig_name), "ML-DSA-%d", bits);
  c.usage_ok = c.eku_ok = c.has_revocation = 1;
  c.self_signed = self_signed;
  c.not_after = NOW + 60 * 86400;
  return c;
}

/* A well-configured public site as of December 2026: hybrid key exchange, P-384 chain. */
static struct pqc_facts good_site(void) {
  struct pqc_facts f;
  memset(&f, 0, sizeof(f));
  f.now = NOW;
  f.tls12 = f.tls13 = 1;
  f.cnsa1_tls13 = (struct pqc_session){.connected = 1, .cipher = 0x1302, .group = GROUP_SECP384R1, .sig_hash_bits = 384};
  f.cnsa1_tls12 = (struct pqc_session){.connected = 1, .cipher = 0xc02c, .group = GROUP_SECP384R1, .sig_hash_bits = 384};
  f.cnsa2 = (struct pqc_session){.connected = 1, .cipher = 0x1302, .group = GROUP_X25519MLKEM768, .sig_hash_bits = 384};
  f.groups[f.n_groups++] = GROUP_X25519;
  f.groups[f.n_groups++] = GROUP_SECP384R1;
  f.groups[f.n_groups++] = GROUP_X25519MLKEM768;
  f.browser_group = f.reversed_group = GROUP_X25519MLKEM768;
  f.n_chains = 1;
  f.chains[0].label = "browser";
  f.chains[0].trusted = 1;
  f.chains[0].n_certs = 3;
  f.chains[0].certs[0] = cert("leaf", PQC_KEY_EC, 384, 384, 0);
  f.chains[0].certs[1] = cert("inter", PQC_KEY_EC, 384, 384, 0);
  f.chains[0].certs[2] = cert("root", PQC_KEY_EC, 384, 256, 1);
  return f;
}

static const struct pqc_finding *find(const struct pqc_report *r, const char *id) {
  for (int i = 0; i < r->n_findings; i++)
    if (strcmp(r->findings[i].id, id) == 0)
      return &r->findings[i];
  return NULL;
}

static int severity(const struct pqc_report *r, const char *id) {
  const struct pqc_finding *f = find(r, id);
  return f ? (int)f->severity : -1;
}

static void test_good_site(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_KEX_READY);
  CHECK(r.ncsc.result == PQC_YES);
  CHECK(r.chrome2027.result == PQC_YES);
  CHECK(r.cnsa1.result == PQC_YES); /* The root's SHA-256 self-signature must not count. */
  CHECK(r.cnsa2.result == PQC_NO);
  CHECK(strstr(r.cnsa2.missing, "ML-KEM-1024") != NULL);
}

static void test_no_pq(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.n_groups = 2;
  f.browser_group = f.reversed_group = GROUP_X25519;
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_NOT_READY);
  CHECK(r.ncsc.result == PQC_NO);
  CHECK(severity(&r, "pq-key-exchange") == PQC_FAIL);
}

static void test_tls12_only(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.tls13 = f.cnsa1_tls13.connected = f.cnsa2.connected = f.n_groups = f.browser_group = f.reversed_group = 0;
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_NOT_READY);
  CHECK(severity(&r, "tls13") == PQC_FAIL);
  CHECK(r.cnsa1.result == PQC_YES); /* RFC 9151 covers TLSv1.2 as well. */
  CHECK(r.cnsa2.result == PQC_NO);
}

static void test_only_obsolete_kyber(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.groups[2] = GROUP_X25519KYBER768;
  f.browser_group = f.reversed_group = GROUP_X25519;
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_NOT_READY);
  CHECK(severity(&r, "obsolete-kyber") == PQC_FAIL);
}

static void test_p256_intermediate(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.chains[0].certs[1] = cert("WE1", PQC_KEY_EC, 256, 384, 0);
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_ACTION_REQUIRED);
  CHECK(r.chrome2027.result == PQC_NO);
  CHECK(strstr(find(&r, "p256-ca")->text, "WE1") != NULL);
  CHECK(strstr(find(&r, "p256-ca")->text, "97 days") != NULL);
  CHECK(strstr(find(&r, "p256-ca")->action, "expires before") != NULL);

  f.chains[0].certs[0].not_after = PQC_CHROME_P256_DEADLINE + 1;
  pqc_assess(&f, &r);
  CHECK(strstr(find(&r, "p256-ca")->action, "outlives") != NULL);
}

/* Chrome's rule is about CA keys: a P-256 leaf alone is only advice. */
static void test_p256_leaf_is_not_a_failure(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.chains[0].certs[0] = cert("leaf", PQC_KEY_EC, 256, 384, 0);
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_KEX_READY);
  CHECK(r.chrome2027.result == PQC_YES);
  CHECK(severity(&r, "leaf-key") == PQC_WARN);
  CHECK(r.cnsa1.result == PQC_NO);
}

/* Chrome's rule only covers public roots, so an untrusted chain can't be a definite failure. */
static void test_private_p256_ca(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.chains[0].trusted = 0;
  f.chains[0].certs[2] = cert("private root", PQC_KEY_EC, 256, 256, 1);
  pqc_assess(&f, &r);
  CHECK(r.chrome2027.result == PQC_UNKNOWN);
  CHECK(severity(&r, "p256-ca") == PQC_WARN);
  CHECK(r.verdict == PQC_KEX_READY);
}

static void test_incomplete_chain_is_unknown(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.chains[0].trusted = 0;
  f.chains[0].n_certs = 1;
  pqc_assess(&f, &r);
  CHECK(r.chrome2027.result == PQC_UNKNOWN);
  CHECK(r.cnsa1.result == PQC_UNKNOWN);
}

static void test_chain_that_does_not_verify(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  snprintf(f.chains[0].verify_error, sizeof(f.chains[0].verify_error), "certificate has expired");
  pqc_assess(&f, &r);
  CHECK(severity(&r, "chain-invalid") == PQC_WARN);

  /* Without the root, the incomplete chain is the finding. */
  f.chains[0].trusted = 0;
  f.chains[0].n_certs = 1;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "chain-invalid") < 0);
}

static void test_composite_oids(void) {
  char name[48];
  CHECK(pqc_composite_mldsa("1.3.6.1.5.5.7.6.37", name, sizeof(name)) == 44);
  CHECK(strcmp(name, "MLDSA44-RSA2048-PSS-SHA256") == 0);
  CHECK(pqc_composite_mldsa("1.3.6.1.5.5.7.6.46", name, sizeof(name)) == 65);
  CHECK(strcmp(name, "MLDSA65-ECDSA-P384-SHA512") == 0);
  CHECK(pqc_composite_mldsa("1.3.6.1.5.5.7.6.54", name, sizeof(name)) == 87);
  CHECK(pqc_composite_mldsa("1.3.6.1.5.5.7.6.36", name, sizeof(name)) == 0);
  CHECK(pqc_composite_mldsa("1.3.6.1.5.5.7.6.55", name, sizeof(name)) == 0);
  CHECK(pqc_composite_mldsa("1.3.6.1.5.5.7.6.370", name, sizeof(name)) == 0);
  CHECK(pqc_composite_mldsa("2.16.840.1.101.3.4.3.18", name, sizeof(name)) == 0);
}

/* A composite ML-DSA chain is post-quantum, but CNSA 2.0 wants ML-DSA-87 on its own. */
static void test_composite_chain(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  for (int i = 0; i < 3; i++) {
    f.chains[0].certs[i].key_type = PQC_KEY_COMPOSITE;
    f.chains[0].certs[i].key_bits = 87;
    f.chains[0].certs[i].sig_is_pq = 1;
    snprintf(f.chains[0].certs[i].sig_name, sizeof(f.chains[0].certs[i].sig_name), "MLDSA87-ECDSA-P384-SHA512");
  }
  pqc_assess(&f, &r);
  CHECK(severity(&r, "pq-authentication") == PQC_PASS);
  CHECK(r.nist_sig.result == PQC_YES);
  CHECK(r.cnsa2.result != PQC_YES);
  CHECK(severity(&r, "leaf-key") < 0);
}

/* Browsers are refused because they don't offer ML-DSA, not because of key exchange. */
static void test_mldsa_only_server(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.browser_group = 0;
  f.chains[0].label = "ML-DSA clients";
  for (int i = 0; i < 3; i++)
    f.chains[0].certs[i] = cert("mldsa", PQC_KEY_MLDSA, 87, 0, i == 2);
  pqc_assess(&f, &r);
  CHECK(severity(&r, "pq-auth-only") == PQC_WARN);
  CHECK(severity(&r, "pq-key-exchange") < 0);

  /* With a classical certificate among them, the cause is unknown again. */
  f.n_chains = 2;
  f.chains[1] = good_site().chains[0];
  pqc_assess(&f, &r);
  CHECK(severity(&r, "pq-auth-only") < 0);
  CHECK(severity(&r, "pq-key-exchange") == PQC_WARN);
}

static void test_hrr_upgrade(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.hrr_upgrade = -1;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "hrr-upgrade") == PQC_INFO);
  f.hrr_upgrade = 1;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "hrr-upgrade") < 0);
  f.hrr_upgrade = 0; /* Not tested. */
  pqc_assess(&f, &r);
  CHECK(severity(&r, "hrr-upgrade") < 0);
}

/* Names from the IANA registry.  Draft hybrids are post-quantum, but no guidance relies on them. */
static void test_draft_groups(void) {
  CHECK(strcmp(pqc_group_name(0x11e9), "SecP256r1MLKEM512") == 0);
  CHECK(strcmp(pqc_group_name(0x11ea), "MLKEM512X25519") == 0);
  CHECK(strcmp(pqc_group_name(0x11ee), "curveSM2MLKEM768") == 0);
  CHECK(strcmp(pqc_group_name(0x11ef), "MLKEM1024X448") == 0);
  CHECK(pqc_group_lookup(0x11ef)->kind == PQC_GROUP_DRAFT);
  CHECK(!pqc_group_is_standard_pq(0x11ef));

  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.n_groups = 0;
  f.groups[f.n_groups++] = GROUP_X25519;
  f.groups[f.n_groups++] = GROUP_MLKEM1024X448;
  f.browser_group = f.reversed_group = GROUP_X25519;
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_NOT_READY);
  CHECK(r.nist_kex.result != PQC_YES);
}

static void test_gate_parse(void) {
  struct pqc_gate g;
  char err[128];
  CHECK(pqc_gate_parse("not-ready,fail,cnsa-2.0,p256-ca,unreachable", &g, err, sizeof(err)));
  CHECK(pqc_gate_needs_pqc(&g));
  CHECK(g.unreachable);
  CHECK(pqc_gate_parse("unreachable", &g, err, sizeof(err)));
  CHECK(!pqc_gate_needs_pqc(&g));
  CHECK(pqc_gate_parse("regressed", &g, err, sizeof(err)) && g.regressed && !pqc_gate_needs_pqc(&g)); /* Also for normal scans. */
  CHECK(pqc_gate_parse("removed", &g, err, sizeof(err)) && g.removed && !g.regressed && !pqc_gate_needs_pqc(&g));
  CHECK(!pqc_gate_parse("not-ready,cnsa-3.0", &g, err, sizeof(err)));
  CHECK(strstr(err, "cnsa-3.0") != NULL);
  CHECK(!pqc_gate_parse("", &g, err, sizeof(err)));
  CHECK(!pqc_gate_parse("fail,,warn", &g, err, sizeof(err)));
}

static void test_gate_check(void) {
  struct pqc_gate g;
  struct pqc_report r;
  char err[128], why[512];
  struct pqc_facts f = good_site(); /* key-exchange-ready, CNSA 2.0 not met. */
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_KEX_READY);

  CHECK(pqc_gate_parse("not-ready,action-required,inconclusive", &g, err, sizeof(err)));
  CHECK(!pqc_gate_check(&g, &r, why, sizeof(why)));
  CHECK(pqc_gate_parse("not-post-quantum", &g, err, sizeof(err)));
  CHECK(pqc_gate_check(&g, &r, why, sizeof(why)));
  CHECK(strstr(why, "key-exchange-ready") != NULL);
  CHECK(pqc_gate_parse("cnsa-2.0", &g, err, sizeof(err)));
  CHECK(pqc_gate_check(&g, &r, why, sizeof(why)));
  CHECK(pqc_gate_parse("ncsc-pq-tls13", &g, err, sizeof(err)));
  CHECK(!pqc_gate_check(&g, &r, why, sizeof(why)));

  /* A listed finding fails unless it passed: pq-authentication is only INFO for classical certificates. */
  CHECK(pqc_gate_parse("pq-key-exchange", &g, err, sizeof(err)));
  CHECK(!pqc_gate_check(&g, &r, why, sizeof(why)));
  CHECK(severity(&r, "pq-authentication") == PQC_INFO);
  CHECK(pqc_gate_parse("pq-authentication", &g, err, sizeof(err)));
  CHECK(pqc_gate_check(&g, &r, why, sizeof(why)));
  CHECK(strcmp(why, "pq-authentication") == 0);

  f.browser_group = f.reversed_group = GROUP_X25519;
  pqc_assess(&f, &r);
  CHECK(pqc_gate_parse("pq-key-exchange", &g, err, sizeof(err)));
  CHECK(pqc_gate_check(&g, &r, why, sizeof(why)));
  CHECK(pqc_gate_parse("fail", &g, err, sizeof(err)));
  CHECK(pqc_gate_check(&g, &r, why, sizeof(why)));

  /* Unknown is not a pass. */
  f = good_site();
  f.chains[0].trusted = 0;
  f.chains[0].n_certs = 1;
  pqc_assess(&f, &r);
  CHECK(r.chrome2027.result == PQC_UNKNOWN);
  CHECK(pqc_gate_parse("chrome-2027-03-15", &g, err, sizeof(err)));
  CHECK(pqc_gate_check(&g, &r, why, sizeof(why)));
}

/* Every finding the policy can produce must be usable with --fail-on. */
static void test_finding_ids_known(void) {
  FILE *src = fopen("pqc.c", "r");
  char line[1024];
  int n = 0;
  CHECK(src != NULL);
  while (src && fgets(line, sizeof(line), src)) {
    char *p = strstr(line, "add(rep, \"");
    if (p == NULL)
      continue;
    p += 10;
    char *end = strchr(p, '"');
    CHECK(end != NULL);
    *end = '\0';
    if (!pqc_finding_id_known(p))
      printf("unknown finding id: %s\n", p);
    CHECK(pqc_finding_id_known(p));
    n++;
  }
  if (src)
    fclose(src);
  CHECK(n > 20);
  CHECK(!pqc_finding_id_known("no-such-finding"));
}

/* Builds a KEXINIT payload (RFC 4253, section 7.1). */
static size_t kexinit(unsigned char *buf, const char *kex, const char *host_keys) {
  const char *lists[10] = {kex, host_keys, "aes256-gcm@openssh.com", "aes256-gcm@openssh.com", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""};
  size_t n = 0;
  buf[n++] = 20;
  memset(buf + n, 0xab, 16);
  n += 16;
  for (int i = 0; i < 10; i++) {
    size_t len = strlen(lists[i]);
    buf[n++] = (unsigned char)(len >> 24); buf[n++] = (unsigned char)(len >> 16); buf[n++] = (unsigned char)(len >> 8); buf[n++] = (unsigned char)len;
    memcpy(buf + n, lists[i], len);
    n += len;
  }
  buf[n++] = 0;
  memset(buf + n, 0, 4);
  return n + 4;
}

static int ssh_severity(const char *kex, const char *host_keys, const char *banner, const char *id, enum pqc_verdict *verdict) {
  unsigned char buf[4096];
  struct pqc_ssh ssh;
  struct pqc_report r;
  size_t n = kexinit(buf, kex, host_keys);
  memset(&ssh, 0, sizeof(ssh));
  snprintf(ssh.banner, sizeof(ssh.banner), "%s", banner);
  CHECK(pqc_ssh_parse_kexinit(buf, n, &ssh));
  pqc_ssh_assess(&ssh, &r);
  if (verdict)
    *verdict = r.verdict;
  return severity(&r, id);
}

static void test_ssh_parse(void) {
  unsigned char buf[4096];
  struct pqc_ssh ssh;
  size_t n = kexinit(buf, "mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519");
  CHECK(pqc_ssh_parse_kexinit(buf, n, &ssh));
  CHECK(strcmp(ssh.kex, "mlkem768x25519-sha256,curve25519-sha256") == 0);
  CHECK(strcmp(ssh.host_keys, "ssh-ed25519") == 0);
  CHECK(strcmp(ssh.ciphers, "aes256-gcm@openssh.com") == 0);
  /* Truncated anywhere, or not a KEXINIT. */
  for (size_t cut = 0; cut < n - 4; cut++)
    CHECK(!pqc_ssh_parse_kexinit(buf, cut, &ssh));
  buf[0] = 21;
  CHECK(!pqc_ssh_parse_kexinit(buf, n, &ssh));
  /* A name-list longer than the packet. */
  n = kexinit(buf, "curve25519-sha256", "ssh-ed25519");
  buf[17] = 0x7f;
  CHECK(!pqc_ssh_parse_kexinit(buf, n, &ssh));
  /* Control characters can't hide a list: they become '?'. */
  n = kexinit(buf, "curve25519-sha256\n,mlkem768x25519-sha256", "ssh-ed25519");
  CHECK(pqc_ssh_parse_kexinit(buf, n, &ssh));
  CHECK(strcmp(ssh.kex, "curve25519-sha256?,mlkem768x25519-sha256") == 0);

  /* Long lists, as large as a packet allows, are read in full rather than refused. */
  size_t big_len = PQC_SSH_MAX_PACKET - 200;
  char *big = malloc(big_len + 1);
  unsigned char *pkt = malloc(PQC_SSH_MAX_PACKET);
  struct pqc_ssh *s = malloc(sizeof(*s));
  if (big == NULL || pkt == NULL || s == NULL)
    exit(1);
  memset(big, 'a', big_len);
  memcpy(big, "curve25519-sha256,", 18);
  memcpy(big + big_len - 22, ",mlkem768x25519-sha256", 22);
  big[big_len] = '\0';
  n = kexinit(pkt, big, "ssh-ed25519");
  CHECK(n <= PQC_SSH_MAX_PACKET);
  CHECK(pqc_ssh_parse_kexinit(pkt, n, s));
  CHECK(strlen(s->kex) == big_len);
  struct pqc_report r;
  pqc_ssh_assess(s, &r);
  CHECK(r.verdict == PQC_KEX_READY);
  free(big);
  free(pkt);
  free(s);
}

static void test_ssh_assess(void) {
  enum pqc_verdict v;
  const char *classical = "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256";

  CHECK(ssh_severity(classical, "ssh-ed25519", "SSH-2.0-OpenSSH_8.9", "ssh-pq-key-exchange", &v) == PQC_FAIL);
  CHECK(v == PQC_NOT_READY);
  CHECK(ssh_severity(classical, "ssh-ed25519", "SSH-2.0-OpenSSH_8.9", "ssh-software", NULL) == PQC_INFO);

  CHECK(ssh_severity("sntrup761x25519-sha512@openssh.com,curve25519-sha256", "ssh-ed25519", "SSH-2.0-OpenSSH_9.6", "ssh-pq-key-exchange", &v) == PQC_WARN);
  CHECK(v == PQC_KEX_READY);

  CHECK(ssh_severity("mlkem768x25519-sha256,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com", "ssh-ed25519", "SSH-2.0-OpenSSH_10.0", "ssh-pq-key-exchange", &v) == PQC_PASS);
  CHECK(v == PQC_KEX_READY);
  CHECK(ssh_severity("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519", "SSH-2.0-OpenSSH_10.0", "ssh-classical-fallback", NULL) == PQC_INFO);
  CHECK(ssh_severity("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519", "SSH-2.0-OpenSSH_10.0", "ssh-software", NULL) < 0);
  CHECK(ssh_severity("mlkem768x25519-sha256", "ssh-ed25519", "SSH-2.0-OpenSSH_10.0", "ssh-classical-fallback", NULL) < 0);
  CHECK(ssh_severity("mlkem1024nistp384-sha384", "ssh-ed25519", "SSH-2.0-x", "ssh-pq-key-exchange", NULL) == PQC_PASS);

  /* Pseudo-algorithms are not key exchange. */
  CHECK(ssh_severity("ext-info-s,kex-strict-s-v00@openssh.com", "ssh-ed25519", "SSH-2.0-x", "ssh-classical-fallback", NULL) < 0);

  CHECK(ssh_severity("curve25519-sha256,diffie-hellman-group1-sha1,diffie-hellman-group14-sha1", "ssh-ed25519", "SSH-2.0-x", "ssh-weak-key-exchange", NULL) == PQC_WARN);
  CHECK(ssh_severity("mlkem768x25519-sha256", "ssh-rsa,rsa-sha2-512", "SSH-2.0-x", "ssh-weak-host-key", NULL) == PQC_WARN);
  CHECK(ssh_severity("mlkem768x25519-sha256", "rsa-sha2-512,ssh-ed25519-cert-v01@openssh.com", "SSH-2.0-x", "ssh-weak-host-key", NULL) < 0);

  CHECK(ssh_severity("mlkem768x25519-sha256", "ssh-ed25519", "SSH-2.0-x", "ssh-pq-host-key", NULL) == PQC_INFO);
  CHECK(ssh_severity("mlkem768x25519-sha256", "ssh-mldsa-65,ssh-ed25519", "SSH-2.0-x", "ssh-pq-host-key", &v) == PQC_PASS);
  CHECK(v == PQC_FULL);
  CHECK(ssh_severity("curve25519-sha256", "ssh-mldsa87-p384", "SSH-2.0-x", "ssh-pq-host-key", &v) == PQC_PASS);
  CHECK(v == PQC_NOT_READY);

  /* Only exact names count: made-up ones that start like real ones are not post-quantum. */
  CHECK(ssh_severity("sntrup761x25519-sha512-not-real,curve25519-sha256", "ssh-ed25519", "SSH-2.0-x", "ssh-pq-key-exchange", &v) == PQC_FAIL);
  CHECK(v == PQC_NOT_READY);
  CHECK(ssh_severity("sntrup761x25519-sha512", "ssh-ed25519", "SSH-2.0-x", "ssh-pq-key-exchange", NULL) == PQC_WARN);
  CHECK(ssh_severity("mlkem768x25519-sha256", "ssh-mldsaX,ssh-mldsa-made-up", "SSH-2.0-x", "ssh-pq-host-key", &v) == PQC_INFO);
  CHECK(v == PQC_KEX_READY);

  /* A huge version number is not undefined behaviour. */
  CHECK(ssh_severity("curve25519-sha256", "ssh-ed25519", "SSH-2.0-OpenSSH_99999999999999999999.1", "ssh-software", NULL) < 0);

  /* Versions are compared as numbers. */
  CHECK(ssh_severity(classical, "ssh-ed25519", "SSH-2.0-OpenSSH_9.10", "ssh-software", NULL) < 0);
  CHECK(ssh_severity(classical, "ssh-ed25519", "SSH-2.0-OpenSSH_9.8p1 Debian", "ssh-software", NULL) == PQC_INFO);
}

static void test_server_ignores_pq(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.reversed_group = GROUP_X25519;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "pq-preference") == PQC_WARN);
  CHECK(r.verdict == PQC_KEX_READY);

  f.browser_group = GROUP_X25519;
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_ACTION_REQUIRED);
}

static void test_legacy_protocols(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.tls10 = 1;
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_ACTION_REQUIRED);
}

static struct pqc_facts cnsa2_site(void) {
  struct pqc_facts f = good_site();
  f.tls12 = 0;
  f.n_groups = 1;
  f.groups[0] = GROUP_MLKEM1024;
  f.browser_group = 0;
  f.reversed_group = GROUP_MLKEM1024;
  f.chains[0].n_certs = 2;
  f.chains[0].certs[0] = cert("leaf", PQC_KEY_MLDSA, 87, 0, 0);
  f.chains[0].certs[1] = cert("root", PQC_KEY_MLDSA, 87, 0, 1);
  f.cnsa1_tls12.connected = f.cnsa1_tls13.connected = 0;
  f.cnsa2.group = GROUP_MLKEM1024;
  return f;
}

/* Checks that a profile is not met, and says why. */
#define CHECK_MISSING(profile, facts, what) do { \
    struct pqc_report rep_; \
    pqc_assess(&(facts), &rep_); \
    CHECK(rep_.profile.result == PQC_NO); \
    CHECK(strstr(rep_.profile.missing, what) != NULL); \
  } while (0)

/* RFC 9151 (TLS), RFC 8603 (certificates) and table II of PP-26-4956. */
static void test_cnsa1_rules(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;

  f.chains[0].certs[0] = cert("leaf", PQC_KEY_EC, 521, 384, 0);
  CHECK_MISSING(cnsa1, f, "P-384 or RSA-3072 server key");
  pqc_assess(&f, &r);
  CHECK(find(&r, "leaf-key") == NULL); /* Not in the suite, but not one of the weak curves NSA warns about. */

  f = good_site(); f.chains[0].certs[0].sig_hash_bits = 512;
  CHECK_MISSING(cnsa1, f, "SHA-384 certificate signatures");
  f = good_site(); f.cnsa1_tls13.sig_hash_bits = 256;
  CHECK_MISSING(cnsa1, f, "SHA-384 handshake signature");
  f = good_site(); f.cnsa1_tls13.cipher = 0x1301;
  CHECK_MISSING(cnsa1, f, "AES-256-GCM");
  f = good_site(); f.cnsa1_tls13.group = GROUP_X25519; /* P-384 is accepted, but not chosen. */
  CHECK_MISSING(cnsa1, f, "P-384 or DH-3072 key exchange");
  f = good_site(); f.tls11 = 1;
  CHECK_MISSING(cnsa1, f, "TLSv1.1 disabled");
  f = good_site(); f.early_data = 1;
  CHECK_MISSING(cnsa1, f, "0-RTT");
  f = good_site(); f.chains[0].certs[1].usage_ok = 0;
  CHECK_MISSING(cnsa1, f, "key usage");
  f = good_site(); f.chains[0].certs[0].has_revocation = 0;
  CHECK_MISSING(cnsa1, f, "CRL or OCSP");
  f = good_site(); f.cnsa1_tls12.cipher = 0xc030; f.cnsa1_tls12.group = 0; /* TLSv1.3 is fine, TLSv1.2 is not. */
  CHECK_MISSING(cnsa1, f, "on TLSv1.2");
  f = good_site(); f.cnsa1_tls13.connected = 0;
  CHECK_MISSING(cnsa1, f, "TLSv1.3");

  /* Finite-field DH and, in TLSv1.2, RSA key transport are allowed. */
  f = good_site(); f.cnsa1_tls13.group = GROUP_FFDHE3072;
  f.cnsa1_tls12 = (struct pqc_session){.connected = 1, .cipher = 0x009f, .dh_bits = 3072, .sig_hash_bits = 384};
  pqc_assess(&f, &r);
  CHECK(r.cnsa1.result == PQC_YES);
  f.cnsa1_tls12.dh_bits = 2048;
  CHECK_MISSING(cnsa1, f, "on TLSv1.2");
  f.cnsa1_tls12 = (struct pqc_session){.connected = 1, .cipher = 0x009d};
  pqc_assess(&f, &r);
  CHECK(r.cnsa1.result == PQC_YES);

  /* A CNSA client can get a better certificate than a browser does. */
  f = good_site();
  f.n_chains = 2;
  f.chains[1] = f.chains[0];
  f.chains[0].certs[0] = cert("leaf", PQC_KEY_EC, 256, 256, 0);
  f.cnsa1_tls12.chain = f.cnsa1_tls13.chain = 1;
  pqc_assess(&f, &r);
  CHECK(r.cnsa1.result == PQC_YES);

  f = good_site(); f.n_chains = 0; f.cnsa1_tls12.connected = f.cnsa1_tls13.connected = 0;
  pqc_assess(&f, &r);
  CHECK(r.cnsa1.result == PQC_UNKNOWN);
}

/* draft-becker-cnsa2-tls-profile and draft-jenkins-cnsa2-pkix-profile. */
static void test_cnsa2_rules(void) {
  struct pqc_facts f = cnsa2_site();
  struct pqc_report r;

  f.groups[f.n_groups++] = GROUP_X25519MLKEM768; f.cnsa2.group = GROUP_X25519MLKEM768;
  CHECK_MISSING(cnsa2, f, "ML-KEM-1024 preferred");
  f = cnsa2_site(); f.groups[0] = f.cnsa2.group = GROUP_SECP384R1MLKEM1024; /* NSA does not count the hybrid. */
  CHECK_MISSING(cnsa2, f, "pure ML-KEM-1024");
  f = cnsa2_site(); f.cnsa2.cipher = 0x1301;
  CHECK_MISSING(cnsa2, f, "AES-256-GCM");
  f = cnsa2_site(); f.early_data = 1;
  CHECK_MISSING(cnsa2, f, "0-RTT");
  f = cnsa2_site(); f.tls10 = 1;
  CHECK_MISSING(cnsa2, f, "TLSv1.1 disabled");
  f = cnsa2_site(); f.chains[0].certs[0].eku_ok = 0;
  CHECK_MISSING(cnsa2, f, "key usage");
  f = cnsa2_site(); f.tls12 = 1; /* TLSv1.2 must follow CNSA 1.0, and here it does not. */
  CHECK_MISSING(cnsa2, f, "TLSv1.2");
  f = cnsa2_site(); snprintf(f.chains[0].certs[0].sig_name, sizeof(f.chains[0].certs[0].sig_name), "SLH-DSA-SHA2-256s");
  CHECK_MISSING(cnsa2, f, "ML-DSA-87 certificate chain");

  /* Holding an ML-DSA certificate is not enough if a CNSA client is given another one. */
  f = cnsa2_site();
  f.n_chains = 2;
  f.chains[1] = good_site().chains[0];
  f.cnsa2.chain = 1;
  CHECK_MISSING(cnsa2, f, "ML-DSA-87 certificate chain");

  f = cnsa2_site(); f.chains[0].trusted = 0; f.chains[0].n_certs = 1; /* The root was never seen. */
  pqc_assess(&f, &r);
  CHECK(r.cnsa2.result == PQC_UNKNOWN);
  CHECK(r.cnsa2.missing[0] != '\0');

  f = cnsa2_site();
  pqc_assess(&f, &r);
  CHECK(find(&r, "cnsa2-only") == NULL);
  f.groups[f.n_groups++] = GROUP_X25519MLKEM768;
  pqc_assess(&f, &r);
  CHECK(r.cnsa2.result == PQC_YES); /* Allowed during the transition. */
  CHECK(severity(&r, "cnsa2-only") == PQC_INFO);
}

/* PP-26-4956, action 2: remove weaker elliptic curve and DH options. */
static void test_weak_groups(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "weak-groups") == PQC_WARN);
  CHECK(strstr(find(&r, "weak-groups")->text, "x25519") != NULL);
  CHECK(strstr(find(&r, "weak-groups")->text, "secp384r1") == NULL);
  CHECK(severity(&r, "nist-unapproved") == PQC_INFO);

  f.groups[0] = GROUP_SECP521R1;
  pqc_assess(&f, &r);
  CHECK(find(&r, "weak-groups") == NULL);
  CHECK(find(&r, "nist-unapproved") == NULL); /* X25519 inside a hybrid is fine. */
  f.chacha20 = 1;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "nist-unapproved") == PQC_INFO);
}

static void test_cnsa2_server(void) {
  struct pqc_facts f = cnsa2_site();
  struct pqc_report r;
  pqc_assess(&f, &r);
  CHECK(r.cnsa2.result == PQC_YES);
  CHECK(r.verdict == PQC_FULL);

  /* The same chain, self-signed by the server and not trusted, proves nothing. */
  f.chains[0].trusted = 0;
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_KEX_READY);
  f.chains[0].trusted = 1;

  /* ML-DSA-65 is post-quantum, but is not CNSA 2.0. */
  f.chains[0].certs[0].key_bits = 65;
  pqc_assess(&f, &r);
  CHECK(r.cnsa2.result == PQC_NO);

  /* A post-quantum leaf signed by a classical CA is not a post-quantum chain. */
  f = good_site();
  f.chains[0].certs[0] = cert("leaf", PQC_KEY_MLDSA, 87, 384, 0);
  f.chains[0].certs[0].sig_is_pq = 0;
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_KEX_READY);
  CHECK(severity(&r, "pq-authentication") == PQC_WARN);
}

/* IR 8547: hybrids count if one component is approved, every ML-KEM size is approved, and no classical signature is. */
static void test_nist(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  pqc_assess(&f, &r);
  CHECK(r.nist_kex.result == PQC_YES);
  CHECK(r.nist_sig.result == PQC_NO); /* P-384 is not enough. */

  f.browser_group = GROUP_X25519; /* Enabled, but not used even when the client asks for it first. */
  pqc_assess(&f, &r);
  CHECK(r.nist_kex.result == PQC_NO);
  f.browser_group = GROUP_X25519MLKEM768;

  f.groups[2] = GROUP_X25519KYBER768; /* Draft Kyber is not FIPS 203. */
  pqc_assess(&f, &r);
  CHECK(r.nist_kex.result == PQC_NO);

  f.groups[2] = GROUP_MLKEM512; /* Approved by NIST, but not in NCSC's profiles. */
  pqc_assess(&f, &r);
  CHECK(r.nist_kex.result == PQC_YES);
  CHECK(r.ncsc.result == PQC_NO);

  f = good_site();
  f.chains[0].n_certs = 2;
  f.chains[0].certs[0] = cert("leaf", PQC_KEY_MLDSA, 44, 0, 0);
  f.chains[0].certs[1] = cert("root", PQC_KEY_MLDSA, 65, 0, 1);
  pqc_assess(&f, &r);
  CHECK(r.nist_sig.result == PQC_YES);
  CHECK(r.cnsa2.result == PQC_NO);

  f.chains[0].trusted = 0; /* The root was never seen, so it could still be classical. */
  f.chains[0].n_certs = 1;
  pqc_assess(&f, &r);
  CHECK(r.nist_sig.result == PQC_UNKNOWN);

  f.n_chains = 0;
  pqc_assess(&f, &r);
  CHECK(r.nist_sig.result == PQC_UNKNOWN);
}

static void test_no_certificate(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.n_chains = 0;
  pqc_assess(&f, &r);
  CHECK(r.chrome2027.result == PQC_UNKNOWN);
  CHECK(r.cnsa2.result == PQC_NO);
  CHECK(r.verdict == PQC_INCONCLUSIVE); /* Not "certificates are still classical": nobody has seen them. */
  CHECK(r.ncsc.result == PQC_YES);
}

static size_t make_hello(unsigned char *b, int hrr) {
  static const unsigned char magic[4] = {0xcf, 0x21, 0xad, 0x74};
  static const unsigned char tail[] = {0x00, 0x13, 0x02, 0x00, 0x00, 0x0c, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x11, 0xec};
  static const unsigned char hrr_random[32] = {
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
  size_t body = 2 + 32 + sizeof(tail);
  memset(b, 0, 9 + body);
  b[0] = 0x16; b[1] = 3; b[2] = 3; b[4] = (unsigned char)(4 + body);
  b[5] = 2; b[8] = (unsigned char)body;
  b[9] = 3; b[10] = 3;
  if (hrr) memcpy(b + 11, hrr_random, 32); else memcpy(b + 11, magic, 4);
  memcpy(b + 43, tail, sizeof(tail));
  return 9 + body;
}

static void test_parse_server_hello(void) {
  unsigned char b[256];
  struct pqc_server_hello sh;
  size_t len = make_hello(b, 0);
  CHECK(pqc_parse_server_hello(b, len, &sh) == 1);
  CHECK(sh.is_tls13 && !sh.is_hrr && sh.cipher == 0x1302 && sh.group == GROUP_X25519MLKEM768);
  len = make_hello(b, 1);
  CHECK(pqc_parse_server_hello(b, len, &sh) == 1 && sh.is_hrr);

  /* Every truncation must be rejected, and every corrupted byte survived. */
  for (size_t i = 0; i < len; i++)
    CHECK(pqc_parse_server_hello(b, i, &sh) == 0);
  /* The exact-size heap copy lets AddressSanitizer catch any over-read. */
  unsigned char *exact = malloc(len);
  for (size_t i = 0; i < len; i++)
    for (int v = 0; v < 256; v++) {
      memcpy(exact, b, len);
      exact[i] = (unsigned char)v;
      pqc_parse_server_hello(exact, len, &sh);
    }
  free(exact);
  CHECK(pqc_parse_server_hello(NULL, 0, &sh) == 0);
}

/* A server that stops answering must not be reported as lacking something. */
static void test_unanswered(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.unanswered = 3; /* Post-quantum was seen anyway, so the verdict stands. */
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_KEX_READY);
  CHECK(severity(&r, "incomplete") == PQC_WARN);

  f.n_groups = 2;
  f.browser_group = f.reversed_group = 0;
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_INCONCLUSIVE);
  CHECK(severity(&r, "pq-key-exchange") == -1);
  CHECK(r.ncsc.result == PQC_UNKNOWN && r.eu_kex.result == PQC_UNKNOWN && r.nist_kex.result == PQC_UNKNOWN);

  f.tls13 = 0; /* The version test could have been dropped too. */
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_INCONCLUSIVE);
  CHECK(severity(&r, "tls13") == -1);

  f = good_site(); /* A browser-like client did get an answer, and it was classical. */
  f.unanswered = 1;
  f.n_groups = 2;
  f.browser_group = GROUP_X25519;
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_NOT_READY);
}

static void test_browser_offer_fails(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.n_groups = 2;
  f.browser_group = f.reversed_group = 0;
  f.browser_offer_fails = 1;
  f.unanswered = 8; /* Explained by the dropped messages, so not inconclusive. */
  pqc_assess(&f, &r);
  CHECK(severity(&r, "browser-offer-fails") == PQC_FAIL);
  CHECK(r.verdict == PQC_NOT_READY);
  f.tls13 = 0;
  f.n_groups = 0;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "browser-offer-fails") == PQC_FAIL);
  CHECK(r.verdict == PQC_NOT_READY);
}

static void test_addresses(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.n_addresses = 3;
  f.addresses[0] = (struct pqc_address){"192.0.2.1", 1, GROUP_X25519MLKEM768};
  f.addresses[1] = (struct pqc_address){"192.0.2.2", 1, GROUP_X25519MLKEM768};
  f.addresses[2] = (struct pqc_address){"192.0.2.3", 0, 0}; /* No answer says nothing about post-quantum. */
  pqc_assess(&f, &r);
  CHECK(severity(&r, "mixed-addresses") == -1);
  CHECK(r.verdict == PQC_KEX_READY);

  f.addresses[1].group = GROUP_X25519;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "mixed-addresses") == PQC_FAIL);
  CHECK(strstr(find(&r, "mixed-addresses")->text, "192.0.2.2") != NULL);
  CHECK(strstr(find(&r, "mixed-addresses")->text, "192.0.2.1") == NULL);
  CHECK(r.verdict == PQC_ACTION_REQUIRED);

  f.addresses[1].group = 0; /* Answered with TLSv1.2. */
  pqc_assess(&f, &r);
  CHECK(severity(&r, "mixed-addresses") == PQC_FAIL);
}

static void test_weak_today(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.rsa_transport = 1;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "obsolete-key-exchange") == PQC_WARN);
  CHECK(strstr(find(&r, "obsolete-key-exchange")->text, "DHE") == NULL);
  CHECK(r.verdict == PQC_KEX_READY);
  f.weak_cipher = "TLS_RSA_WITH_3DES_EDE_CBC_SHA";
  pqc_assess(&f, &r);
  CHECK(strstr(find(&r, "broken-ciphers")->text, "3DES") != NULL);
  CHECK(r.verdict == PQC_ACTION_REQUIRED);

  f = good_site();
  f.chains[0].certs[2].sig_hash_bits = 160; /* A root's own signature doesn't matter. */
  pqc_assess(&f, &r);
  CHECK(severity(&r, "weak-certificate") == -1);
  f.chains[0].certs[1].sig_hash_bits = 160;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "weak-certificate") == PQC_FAIL);
  f = good_site();
  f.chains[0].certs[0] = cert("leaf", PQC_KEY_RSA, 1024, 256, 0);
  pqc_assess(&f, &r);
  CHECK(severity(&r, "weak-certificate") == PQC_FAIL);
}

/* ECCG ACM 3.0 agrees only to hybrids in TLS, so pure ML-KEM doesn't count. */
static void test_eu(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  pqc_assess(&f, &r);
  CHECK(r.eu_kex.result == PQC_YES);
  f.groups[2] = GROUP_MLKEM1024;
  f.browser_group = GROUP_X25519;
  pqc_assess(&f, &r);
  CHECK(r.eu_kex.result == PQC_NO);
  CHECK(r.ncsc.result == PQC_YES);
  f.groups[2] = GROUP_X25519MLKEM768; /* Enabled, but not used. */
  pqc_assess(&f, &r);
  CHECK(r.eu_kex.result == PQC_NO);
}

static void test_http_headers(void) {
  struct pqc_software s;
#define HEADERS(text) pqc_parse_http_headers("HTTP/1.1 200 OK\r\n" text "\r\n", &s)
  HEADERS("server: cloudflare\r\n");
  CHECK(s.platform && strcmp(s.platform, "Cloudflare") == 0);
  HEADERS("Server: nginx\r\nVia: 1.1 abc.cloudfront.net (CloudFront)\r\n"); /* The CDN is in front. */
  CHECK(s.platform && strcmp(s.platform, "Amazon CloudFront") == 0);
  HEADERS("Server: Apache/2.4.57 (Unix) OpenSSL/3.0.9\r\n");
  CHECK(s.platform == NULL);
  CHECK(strcmp(s.server, "Apache/2.4.57 (Unix) OpenSSL/3.0.9") == 0);
  CHECK(s.openssl_major == 3 && s.openssl_minor == 0);
  HEADERS("Server: a\033[31mb\r\n"); /* Must not reach the terminal. */
  CHECK(strcmp(s.server, "a?[31mb") == 0);
  HEADERS("X-Note: Server: cloudflare\r\n\r\nServer: cloudflare\r\n"); /* Not a header name; then the body. */
  CHECK(s.platform == NULL && s.server[0] == 0);
  pqc_parse_http_headers("220 mail ready\r\nServer: cloudflare\r\n", &s);
  CHECK(s.platform == NULL && s.server[0] == 0);
  pqc_parse_http_headers("", &s);
  CHECK(s.server[0] == 0);

  struct pqc_facts f = good_site();
  struct pqc_report r;
  HEADERS("Server: Apache OpenSSL/3.0.9\r\n");
  f.software = s;
  pqc_assess(&f, &r); /* Post-quantum works, whatever the header says. */
  CHECK(severity(&r, "old-openssl") == -1);
  f.n_groups = 2;
  f.browser_group = f.reversed_group = GROUP_X25519;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "old-openssl") == PQC_INFO);
  f.software.openssl_minor = 5;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "old-openssl") == -1);
}

static void test_lost_connections(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  f.unanswered = 1;
  f.cnsa1_tls13 = (struct pqc_session){.unanswered = 1};
  pqc_assess(&f, &r);
  CHECK(r.cnsa1.result == PQC_UNKNOWN);
  CHECK(strcmp(r.cnsa1.missing, "the server stopped answering") == 0);
  f.cnsa1_tls12.cipher = 0xc02b; /* Known to be wrong, whatever the lost connection would have shown. */
  pqc_assess(&f, &r);
  CHECK(r.cnsa1.result == PQC_NO);

  f = good_site();
  f.unanswered = f.browser_chain_lost = 1;
  f.chains[0].certs[1] = cert("WE1", PQC_KEY_EC, 256, 384, 0);
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_INCONCLUSIVE);
  CHECK(r.chrome2027.result == PQC_UNKNOWN);
  CHECK(severity(&r, "p256-ca") == -1);
  CHECK(severity(&r, "p256-ca-alternate") == PQC_WARN);
}

/* Every handshake was refused, but by a server that is there: that says nothing about its key exchange. */
static void test_nothing_negotiated(void) {
  struct pqc_facts f;
  struct pqc_report r;
  memset(&f, 0, sizeof(f));
  f.now = NOW;
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_INCONCLUSIVE);
  CHECK(severity(&r, "nothing-negotiated") == PQC_WARN);
  CHECK(severity(&r, "tls13") == -1);
  CHECK(r.ncsc.result == PQC_UNKNOWN && r.asd2030.result == PQC_UNKNOWN);
  CHECK(strcmp(r.ncsc.missing, "no connection could be made") == 0);

  f.ssl_legacy = 1; /* An SSLv3-only server is known to be bad. */
  pqc_assess(&f, &r);
  CHECK(r.verdict == PQC_NOT_READY);
  CHECK(severity(&r, "nothing-negotiated") == -1);
}

static void test_tls12(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "tls12-p384") == PQC_PASS);
  CHECK(severity(&r, "extended-master-secret") == -1);
  CHECK(strstr(find(&r, "weak-groups")->text, "TLSv1.2") == NULL);

  f.p256_tls12 = (struct pqc_session){.connected = 1, .group = GROUP_SECP256R1};
  pqc_assess(&f, &r);
  CHECK(strstr(find(&r, "weak-groups")->text, "secp256r1 (TLSv1.2)") != NULL);

  f.cnsa1_tls12.group = GROUP_X25519;
  f.cnsa1_tls12.no_ems = 1;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "tls12-p384") == PQC_WARN);
  CHECK(severity(&r, "extended-master-secret") == PQC_WARN);
  CHECK(r.verdict == PQC_KEX_READY); /* Advice, not a failure. */

  f.cnsa1_tls12.group = 0; /* RSA or DHE: covered by another finding. */
  pqc_assess(&f, &r);
  CHECK(severity(&r, "tls12-p384") == -1);
}

static void test_asd(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  pqc_assess(&f, &r);
  CHECK(r.asd2030.result == PQC_NO);
  CHECK(strcmp(r.asd2030.missing, "TLSv1.2 and older disabled, an ML-KEM-1024 group, ML-DSA-87 certificate chain") == 0);

  f.tls12 = 0;
  f.groups[f.n_groups++] = GROUP_SECP384R1MLKEM1024;
  for (int i = 0; i < 3; i++)
    f.chains[0].certs[i] = cert("pq", PQC_KEY_MLDSA, 87, 0, i == 2);
  pqc_assess(&f, &r);
  CHECK(strcmp(r.asd2030.missing, "ML-KEM-1024 preferred") == 0);
  f.cnsa2.group = GROUP_SECP384R1MLKEM1024; /* Hybrids are not recommended, but allowed. */
  pqc_assess(&f, &r);
  CHECK(r.asd2030.result == PQC_YES);
  f.cnsa2.cipher = 0x1301;
  pqc_assess(&f, &r);
  CHECK(strcmp(r.asd2030.missing, "AES-256-GCM preferred") == 0);
  f.cnsa2.cipher = 0x1302;
  f.chains[0].certs[1] = cert("pq", PQC_KEY_MLDSA, 65, 0, 0);
  pqc_assess(&f, &r);
  CHECK(strcmp(r.asd2030.missing, "ML-DSA-87 certificate chain") == 0);
}

static void test_share_checks(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;

  pqc_assess(&f, &r); /* Not tested: no finding. */
  CHECK(find(&r, "hybrid-share-validation") == NULL);

  for (int i = 0; i < PQC_SHARE_CASES; i++)
    f.share_checks[i] = (struct pqc_share_check){PQC_SHARE_ALERT, 47};
  pqc_assess(&f, &r);
  CHECK(severity(&r, "hybrid-share-validation") == PQC_PASS);
  CHECK(r.verdict == PQC_KEX_READY);

  f.share_checks[PQC_SHARE_SHORT] = (struct pqc_share_check){PQC_SHARE_CLOSED, -1}; /* Closing also refuses. */
  pqc_assess(&f, &r);
  CHECK(severity(&r, "hybrid-share-validation") == PQC_PASS);

  f.share_checks[PQC_SHARE_BAD_MLKEM] = (struct pqc_share_check){PQC_SHARE_ALERT, 40};
  pqc_assess(&f, &r);
  CHECK(severity(&r, "hybrid-share-validation") == PQC_INFO);
  CHECK(strstr(find(&r, "hybrid-share-validation")->text, "handshake_failure") != NULL);

  f.share_checks[PQC_SHARE_SHORT] = (struct pqc_share_check){PQC_SHARE_RETRY, -1};
  pqc_assess(&f, &r);
  CHECK(severity(&r, "hybrid-share-validation") == PQC_INFO);
  CHECK(strstr(find(&r, "hybrid-share-validation")->text, "one byte missing") != NULL);

  f.share_checks[PQC_SHARE_ZERO_X25519] = (struct pqc_share_check){PQC_SHARE_ACCEPTED, -1};
  pqc_assess(&f, &r);
  CHECK(severity(&r, "hybrid-share-validation") == PQC_FAIL);
  CHECK(strstr(find(&r, "hybrid-share-validation")->text, "all-zero X25519") != NULL);
  CHECK(r.verdict == PQC_ACTION_REQUIRED);

  for (int i = 0; i < PQC_SHARE_CASES; i++) /* No answer at all says nothing. */
    f.share_checks[i] = (struct pqc_share_check){PQC_SHARE_SILENT, -1};
  pqc_assess(&f, &r);
  CHECK(find(&r, "hybrid-share-validation") == NULL);
  CHECK(strcmp(pqc_tls_alert_name(47), "illegal_parameter") == 0);
  CHECK(strcmp(pqc_tls_alert_name(255), "unknown") == 0);
}

static void test_policy(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  struct pqc_gate gate;
  char why[256], err[128];

  pqc_assess(&f, &r); /* The default: NIST IR 8547, signatures still due. */
  CHECK(r.policy == pqc_policy_default());
  CHECK(strcmp(r.policy->id, "nist") == 0);
  CHECK(severity(&r, "policy-deadline") == PQC_INFO);
  CHECK(r.policy_days[1] > 3000);
  CHECK(r.verdict == PQC_KEX_READY);

  f.policy = pqc_policy_lookup("chrome");
  pqc_assess(&f, &r);
  CHECK(severity(&r, "policy-deadline") == PQC_PASS);

  f.policy = pqc_policy_lookup("cnsa2"); /* 1 January 2027 is 24 days after NOW. */
  pqc_assess(&f, &r);
  CHECK(severity(&r, "policy-deadline") == PQC_WARN);
  CHECK(r.policy_days[0] == 24);
  CHECK(r.verdict == PQC_KEX_READY);

  f.now = (time_t)1798761600; /* The day it is due: overdue. */
  pqc_assess(&f, &r);
  CHECK(severity(&r, "policy-deadline") == PQC_FAIL);
  CHECK(r.verdict == PQC_ACTION_REQUIRED);
  CHECK(pqc_gate_parse("overdue", &gate, err, sizeof(err)) && gate.overdue && pqc_gate_needs_pqc(&gate));
  CHECK(pqc_gate_check(&gate, &r, why, sizeof(why)) && strstr(why, "overdue under cnsa2") != NULL);

  f.now = NOW;
  pqc_assess(&f, &r);
  CHECK(!pqc_gate_check(&gate, &r, why, sizeof(why)));

  f.policy = pqc_policy_lookup("us-federal"); /* Two deadlines, two findings. */
  pqc_assess(&f, &r);
  int n = 0;
  for (int i = 0; i < r.n_findings; i++)
    n += strcmp(r.findings[i].id, "policy-deadline") == 0;
  CHECK(n == 1); /* Key establishment is met; signatures are not. */
  CHECK(strstr(find(&r, "policy-deadline")->text, "31 December 2031") != NULL);

  CHECK(pqc_policy_lookup("nope") == NULL);
  CHECK(strstr(pqc_policy_ids(), "uk-ncsc") != NULL);
  CHECK(pqc_profile_count() == 8 && strcmp(pqc_profile_id(7), "cnsa-2.0") == 0 && pqc_profile_id(8) == NULL);
}

static void test_certificate_lifetime(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;
  struct pqc_cert *leaf = &f.chains[0].certs[0];

  leaf->not_before = NOW - 10 * 86400;
  leaf->not_after = leaf->not_before + 90 * 86400 - 1; /* Let's Encrypt: 90 days. */
  pqc_assess(&f, &r);
  CHECK(severity(&r, "certificate-lifetime") == PQC_INFO);
  CHECK(strstr(find(&r, "certificate-lifetime")->text, "90 days") != NULL);

  leaf->not_after = leaf->not_before + 47 * 86400 - 1;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "certificate-lifetime") == PQC_PASS);

  leaf->not_after = leaf->not_before + 365 * 86400; /* Issued after 15 March 2026: at most 200 days. */
  pqc_assess(&f, &r);
  CHECK(severity(&r, "certificate-lifetime") == PQC_WARN);

  leaf->not_before = (time_t)1773532800 - 86400; /* Issued the day before: 398 days were still allowed. */
  leaf->not_after = leaf->not_before + 365 * 86400;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "certificate-lifetime") == PQC_INFO);

  f.chains[0].trusted = 0; /* Private CAs have no such limits. */
  pqc_assess(&f, &r);
  CHECK(find(&r, "certificate-lifetime") == NULL);
}

static void test_origin(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;

  f.origin_tested = 1;
  snprintf(f.origin.ip, sizeof(f.origin.ip), "192.0.2.7");
  pqc_assess(&f, &r);
  CHECK(severity(&r, "origin-pq-key-exchange") == PQC_INFO);

  f.origin.answered = 1;
  f.origin.group = GROUP_X25519;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "origin-pq-key-exchange") == PQC_FAIL);
  CHECK(r.verdict == PQC_ACTION_REQUIRED);

  f.origin.group = 0;
  pqc_assess(&f, &r);
  CHECK(strstr(find(&r, "origin-pq-key-exchange")->text, "no TLSv1.3") != NULL);

  f.origin.group = GROUP_X25519MLKEM768;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "origin-pq-key-exchange") == PQC_PASS);
  CHECK(r.verdict == PQC_KEX_READY);
}

/* Builds an IKE_SA_INIT response: SA with one proposal, then the notifications given. */
static size_t ike_response(unsigned char *m, const unsigned char spi[8], const uint16_t (*transforms)[2], int n_transforms, const uint16_t *notifies, int n_notifies) {
  size_t n = 28;
  int next_at = 16;
  memcpy(m, spi, 8);
  memset(m + 8, 0x11, 8);
  m[17] = 0x20; m[18] = 34; m[19] = 0x20;
  memset(m + 20, 0, 4);
  if (n_transforms > 0) {
    m[next_at] = 33;
    size_t sa = n;
    next_at = (int)n;
    n += 4;
    size_t prop = n;
    m[n++] = 0; m[n++] = 0; n += 2;
    m[n++] = 1; m[n++] = 1; m[n++] = 0; m[n++] = (unsigned char)n_transforms;
    for (int i = 0; i < n_transforms; i++) {
      int bits = transforms[i][0] == 1;
      m[n++] = i + 1 == n_transforms ? 0 : 3; m[n++] = 0;
      m[n++] = 0; m[n++] = bits ? 12 : 8;
      m[n++] = (unsigned char)transforms[i][0]; m[n++] = 0;
      m[n++] = (unsigned char)(transforms[i][1] >> 8); m[n++] = (unsigned char)transforms[i][1];
      if (bits) { m[n++] = 0x80; m[n++] = 0x0e; m[n++] = 0x01; m[n++] = 0x00; }
    }
    m[prop + 2] = (unsigned char)((n - prop) >> 8); m[prop + 3] = (unsigned char)(n - prop);
    m[sa + 1] = 0; m[sa + 2] = (unsigned char)((n - sa) >> 8); m[sa + 3] = (unsigned char)(n - sa);
  }
  for (int i = 0; i < n_notifies; i++) {
    m[next_at] = 41;
    next_at = (int)n;
    size_t start = n;
    n += 4;
    m[n++] = 0; m[n++] = 0; m[n++] = (unsigned char)(notifies[i] >> 8); m[n++] = (unsigned char)notifies[i];
    if (notifies[i] == IKE_NOTIFY_INVALID_KE_PAYLOAD) { m[n++] = 0; m[n++] = 19; }
    if (notifies[i] == IKE_NOTIFY_COOKIE) { memset(m + n, 0xcc, 16); n += 16; }
    m[start + 1] = 0; m[start + 2] = (unsigned char)((n - start) >> 8); m[start + 3] = (unsigned char)(n - start);
  }
  m[next_at] = 0;
  m[24] = 0; m[25] = 0; m[26] = (unsigned char)(n >> 8); m[27] = (unsigned char)n;
  return n;
}

static size_t put_string(unsigned char *out, const void *p, size_t len) {
  out[0] = (unsigned char)(len >> 24), out[1] = (unsigned char)(len >> 16), out[2] = (unsigned char)(len >> 8), out[3] = (unsigned char)len;
  memcpy(out + 4, p, len);
  return 4 + len;
}

static void test_ssh_kex_proof(void) {
  unsigned char msg[256], blob[128], key[64] = {0}, value[32] = {0}, sig[64] = {0};
  size_t blob_len = put_string(blob, "ssh-ed25519", 11);
  blob_len += put_string(blob + blob_len, sig, sizeof(sig));
  size_t len = 1;
  msg[0] = 31;
  len += put_string(msg + len, key, sizeof(key));
  len += put_string(msg + len, value, sizeof(value));
  len += put_string(msg + len, blob, blob_len);

  struct pqc_ssh_kex_reply r;
  CHECK(pqc_ssh_parse_kex_reply(msg, len, &r));
  CHECK(r.host_key_len == 64 && r.server_value_len == 32 && r.sig_len == 64 && strcmp(r.sig_alg, "ssh-ed25519") == 0);
  CHECK(r.host_key == msg + 5 && r.sig == msg + len - 64);
  for (size_t cut = 0; cut < len; cut++) /* Every truncation is refused. */
    CHECK(!pqc_ssh_parse_kex_reply(msg, cut, &r));
  msg[len] = 0;
  CHECK(!pqc_ssh_parse_kex_reply(msg, len + 1, &r)); /* Nothing may follow. */
  msg[0] = 30;
  CHECK(!pqc_ssh_parse_kex_reply(msg, len, &r));
  msg[0] = 31;
  msg[len - 64 - 4 - 11] = '\n'; /* A control character in the algorithm name. */
  CHECK(!pqc_ssh_parse_kex_reply(msg, len, &r));
  msg[1] = 0xff; /* A length past the end. */
  CHECK(!pqc_ssh_parse_kex_reply(msg, len, &r));

  struct pqc_ssh ssh;
  struct pqc_report rep;
  memset(&ssh, 0, sizeof(ssh));
  strcpy(ssh.banner, "SSH-2.0-OpenSSH_10.0");
  strcpy(ssh.kex, "mlkem768x25519-sha256,curve25519-sha256");
  strcpy(ssh.host_keys, "ssh-ed25519");
  ssh.proofs[0].result = PQC_SSH_PROOF_PROVEN; /* mlkem768x25519-sha256 */
  strcpy(ssh.proofs[0].host_key, "ssh-ed25519");
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-key-exchange") == PQC_PASS && strstr(find(&rep, "ssh-pq-key-exchange")->text, "signed by the ssh-ed25519") != NULL);
  CHECK(find(&rep, "ssh-pq-kex-unproven") == NULL && rep.verdict == PQC_KEX_READY);

  ssh.proofs[0].result = PQC_SSH_PROOF_FAILED; /* It no longer counts... */
  ssh.proofs[0].host_key[0] = '\0';
  strcpy(ssh.proofs[0].error, "the host key's signature doesn't match the exchange");
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-kex-unproven") == PQC_FAIL && strstr(find(&rep, "ssh-pq-kex-unproven")->text, "doesn't match") != NULL);
  CHECK(strstr(find(&rep, "ssh-pq-kex-unproven")->text, "mlkem768x25519-sha256 is offered") != NULL);
  CHECK(severity(&rep, "ssh-pq-key-exchange") == PQC_FAIL && rep.verdict == PQC_NOT_READY);
  CHECK(find(&rep, "ssh-classical-fallback") == NULL);

  /* Tried, but nothing completed: a hostile or broken server can force this, so it is not a pass. */
  ssh.proofs[0].result = PQC_SSH_PROOF_UNVERIFIED;
  ssh.proofs[0].error[0] = '\0';
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-key-exchange") == PQC_WARN && find(&rep, "ssh-pq-kex-unproven") == NULL);
  CHECK(strstr(find(&rep, "ssh-pq-key-exchange")->text, "could be completed to verify") != NULL);
  ssh.proofs[0].result = PQC_SSH_PROOF_UNTESTED; /* Not tried (no proof run): the offer is reported as before. */
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-key-exchange") == PQC_PASS);

  /* One fails, but another ML-KEM one is proven. */
  ssh.proofs[0].result = PQC_SSH_PROOF_FAILED;
  strcpy(ssh.proofs[0].error, "the host key's signature doesn't match the exchange");
  ssh.proofs[2].result = PQC_SSH_PROOF_PROVEN; /* mlkem1024nistp384-sha384 */
  strcpy(ssh.proofs[2].host_key, "ecdsa-sha2-nistp384");
  strcpy(ssh.kex, "curve25519-sha256,mlkem768x25519-sha256,mlkem1024nistp384-sha384");
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-key-exchange") == PQC_PASS && strstr(find(&rep, "ssh-pq-key-exchange")->text, "mlkem768x25519") == NULL);
  CHECK(strstr(find(&rep, "ssh-pq-key-exchange")->text, "A complete mlkem1024nistp384-sha384 exchange was signed by the ecdsa-sha2-nistp384") != NULL);
  CHECK(severity(&rep, "ssh-pq-kex-unproven") == PQC_FAIL && rep.verdict == PQC_KEX_READY);

  /* One fails, and the other could not be verified: the claim left is a warning. */
  ssh.proofs[2].result = PQC_SSH_PROOF_UNVERIFIED;
  ssh.proofs[2].host_key[0] = '\0';
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-key-exchange") == PQC_WARN && severity(&rep, "ssh-pq-kex-unproven") == PQC_FAIL);
  CHECK(strstr(find(&rep, "ssh-pq-key-exchange")->text, "(mlkem1024nistp384-sha384)") != NULL && rep.verdict == PQC_KEX_READY);

  /* Both fail: one finding names each, and nothing post-quantum is left. */
  ssh.proofs[2].result = PQC_SSH_PROOF_FAILED;
  strcpy(ssh.proofs[2].error, "the server's public key is invalid");
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-kex-unproven") == PQC_FAIL && rep.verdict == PQC_NOT_READY);
  CHECK(strstr(find(&rep, "ssh-pq-kex-unproven")->text, "mlkem768x25519-sha256 (the host key's signature doesn't match the exchange), mlkem1024nistp384-sha384 (the server's public key is invalid)") != NULL);

  /* A name listed twice is still only a claim. */
  memset(ssh.proofs, 0, sizeof(ssh.proofs));
  ssh.proofs[2].result = PQC_SSH_PROOF_UNVERIFIED;
  strcpy(ssh.kex, "mlkem1024nistp384-sha384,mlkem1024nistp384-sha384,curve25519-sha256");
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-key-exchange") == PQC_WARN);
  ssh.proofs[0].result = PQC_SSH_PROOF_UNVERIFIED; /* Two names, each listed twice. */
  strcpy(ssh.kex, "mlkem768x25519-sha256,mlkem1024nistp384-sha384,mlkem768x25519-sha256,mlkem1024nistp384-sha384");
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-key-exchange") == PQC_WARN);
  strcpy(ssh.kex, "curve25519-sha256,mlkem768x25519-sha256,mlkem1024nistp384-sha384");

  /* A result for a key exchange the server doesn't offer is ignored. */
  memset(ssh.proofs, 0, sizeof(ssh.proofs));
  ssh.proofs[1].result = PQC_SSH_PROOF_FAILED;
  strcpy(ssh.proofs[1].error, "x");
  pqc_ssh_assess(&ssh, &rep);
  CHECK(find(&rep, "ssh-pq-kex-unproven") == NULL && severity(&rep, "ssh-pq-key-exchange") == PQC_PASS);
}

static void test_ssh_host_key_proof(void) {
  struct pqc_ssh ssh;
  struct pqc_report rep;
  memset(&ssh, 0, sizeof(ssh));
  strcpy(ssh.banner, "SSH-2.0-OpenSSH_10.5");
  strcpy(ssh.kex, "mlkem768x25519-sha256,curve25519-sha256");
  ssh.proofs[0].result = PQC_SSH_PROOF_PROVEN;
  strcpy(ssh.proofs[0].host_key, "ssh-ed25519");

  /* OpenSSH's name counts; its certificate form doesn't (the CA's signature may be classical). */
  strcpy(ssh.host_keys, "ssh-mldsa44-ed25519-cert-v01@openssh.com,ssh-ed25519");
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-host-key") == PQC_INFO && rep.verdict == PQC_KEX_READY);
  CHECK(strcmp(pqc_ssh_host_key_kind_id("ssh-mldsa44-ed25519@openssh.com"), "pq") == 0);
  CHECK(strcmp(pqc_ssh_host_key_kind_id("ssh-mldsa44-ed25519-cert-v01@openssh.com"), "classical") == 0);

  strcpy(ssh.host_keys, "ssh-mldsa44-ed25519@openssh.com,ssh-ed25519");
  ssh.host_key_proof.result = PQC_SSH_PROOF_PROVEN;
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-host-key") == PQC_PASS && strstr(find(&rep, "ssh-pq-host-key")->text, "signed a complete key exchange") != NULL);
  CHECK(find(&rep, "ssh-pq-host-key-unproven") == NULL && rep.verdict == PQC_FULL);

  ssh.host_key_proof.result = PQC_SSH_PROOF_FAILED; /* It no longer counts. */
  strcpy(ssh.host_key_proof.error, "the host key's signature doesn't match the exchange");
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-host-key-unproven") == PQC_FAIL && strstr(find(&rep, "ssh-pq-host-key-unproven")->text, "doesn't match") != NULL);
  CHECK(severity(&rep, "ssh-pq-host-key") == PQC_INFO && rep.verdict == PQC_KEX_READY);
  strcpy(ssh.host_keys, "ssh-mldsa44-ed25519@openssh.com,ssh-mldsa-87"); /* Another one, not checked, still counts. */
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-host-key-unproven") == PQC_FAIL && severity(&rep, "ssh-pq-host-key") == PQC_PASS);
  CHECK(strcmp(find(&rep, "ssh-pq-host-key")->text, "A post-quantum host key is offered: ssh-mldsa-87") == 0 && rep.verdict == PQC_FULL);

  /* Tried, but nothing completed: a claim, also when the name is listed twice. */
  ssh.host_key_proof.result = PQC_SSH_PROOF_UNVERIFIED;
  ssh.host_key_proof.error[0] = '\0';
  strcpy(ssh.host_keys, "ssh-mldsa44-ed25519@openssh.com,ssh-mldsa44-ed25519@openssh.com");
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-host-key") == PQC_WARN && find(&rep, "ssh-pq-host-key-unproven") == NULL);
  strcpy(ssh.host_keys, "ssh-mldsa44-ed25519@openssh.com");
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-host-key") == PQC_WARN && find(&rep, "ssh-pq-host-key-unproven") == NULL);
  /* Both names are the same key, so a result for one can't be hidden behind the other. */
  strcpy(ssh.host_keys, "ssh-mldsa44-ed25519@openssh.com,ssh-mldsa44-ed25519");
  CHECK(strcmp(pqc_ssh_proved_host_key(ssh.host_keys), "ssh-mldsa44-ed25519") == 0);
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-host-key") == PQC_WARN);
  ssh.host_key_proof.result = PQC_SSH_PROOF_FAILED;
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-host-key-unproven") == PQC_FAIL && severity(&rep, "ssh-pq-host-key") == PQC_INFO && rep.verdict == PQC_KEX_READY);
  strcpy(ssh.host_keys, "ssh-mldsa44-ed25519,ssh-ed25519");
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-host-key-unproven") == PQC_FAIL && rep.verdict == PQC_KEX_READY);
  CHECK(pqc_ssh_proved_host_key("ssh-ed25519,ssh-mldsa44-ed25519-cert") == NULL);
  CHECK(strcmp(pqc_ssh_host_key_kind_id("ssh-mldsa44-ed25519-cert"), "classical") == 0);
  strcpy(ssh.host_keys, "ssh-mldsa44-ed25519@openssh.com");
  ssh.host_key_proof.result = PQC_SSH_PROOF_UNTESTED; /* Not tried: reported as before. */
  pqc_ssh_assess(&ssh, &rep);
  CHECK(severity(&rep, "ssh-pq-host-key") == PQC_PASS);
}

static void test_quic(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;

  pqc_assess(&f, &r);
  CHECK(find(&r, "quic-pq-key-exchange") == NULL); /* Not asked for. */
  f.quic_tested = 1;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "quic-pq-key-exchange") == PQC_INFO);
  f.quic_answered = 1;
  strcpy(f.quic_group, "X25519MLKEM768");
  pqc_assess(&f, &r);
  CHECK(severity(&r, "quic-pq-key-exchange") == PQC_PASS);
  strcpy(f.quic_group, "x25519");
  pqc_assess(&f, &r);
  CHECK(severity(&r, "quic-pq-key-exchange") == PQC_FAIL && r.verdict == PQC_ACTION_REQUIRED);
  f.quic_group[0] = '\0';
  pqc_assess(&f, &r);
  CHECK(severity(&r, "quic-pq-key-exchange") == PQC_INFO); /* Completed, but the group isn't known: no verdict either way. */
  strcpy(f.quic_group, "brainpoolP256r1tls13");
  pqc_assess(&f, &r);
  CHECK(severity(&r, "quic-pq-key-exchange") == PQC_FAIL);
  CHECK(pqc_group_by_name("P-256") == pqc_group_lookup(GROUP_SECP256R1) && pqc_group_by_name("x25519mlkem768") == pqc_group_lookup(GROUP_X25519MLKEM768));
  CHECK(pqc_group_by_name("nonsense") == NULL);
}

static void test_unproven(void) {
  struct pqc_facts f = good_site();
  struct pqc_report r;

  /* testPQC removed X25519MLKEM768 from the groups and the browser result, and listed it here. */
  f.n_groups = 2;
  f.browser_group = 0;
  f.unproven[f.n_unproven++] = GROUP_X25519MLKEM768;
  pqc_assess(&f, &r);
  CHECK(severity(&r, "pq-group-unproven") == PQC_FAIL);
  CHECK(strstr(find(&r, "pq-group-unproven")->text, "X25519MLKEM768") != NULL);
  CHECK(severity(&r, "pq-key-exchange") == PQC_FAIL);
  CHECK(r.verdict == PQC_NOT_READY);
}

static void test_ike(void) {
  static const unsigned char spi[8] = {1, 2, 3, 4, 5, 6, 7, 8}, other[8] = {9};
  static const uint16_t pq[][2] = {{1, 20}, {2, 6}, {4, 31}, {6, IKE_KE_MLKEM768}};
  static const uint16_t classical[][2] = {{1, 12}, {2, 5}, {3, 12}, {4, 19}, {6, 0}};
  static const uint16_t pure[][2] = {{1, 20}, {2, 6}, {4, IKE_KE_MLKEM1024}};
  const uint16_t intermediate[] = {IKE_NOTIFY_INTERMEDIATE_EXCHANGE_SUPPORTED};
  unsigned char m[1024];
  struct pqc_ike_reply ike;
  struct pqc_report r;

  size_t n = ike_response(m, spi, pq, 4, intermediate, 1);
  CHECK(pqc_ike_parse_response(m, n, spi, &ike));
  CHECK(ike.has_sa && ike.encr == 20 && ike.encr_bits == 256 && ike.prf == 6 && ike.ke == 31 && ike.addke[0] == IKE_KE_MLKEM768 && ike.intermediate);
  pqc_ike_assess(&ike, &r);
  CHECK(severity(&r, "ike-pq-key-exchange") == PQC_PASS && r.verdict == PQC_KEX_READY);
  CHECK(strstr(find(&r, "ike-pq-key-exchange")->text, "ML-KEM-768 as additional key exchange 1") != NULL);

  CHECK(!pqc_ike_parse_response(m, n, other, &ike)); /* Someone else's exchange. */
  CHECK(ike.has_sa && ike.addke[0] == IKE_KE_MLKEM768); /* A rejected message leaves the last good reply alone. */
  for (size_t cut = 0; cut < n; cut++) /* Every truncation is refused, never read past. */
    CHECK(!pqc_ike_parse_response(m, cut, spi, &ike));
  unsigned char bad[1024];
  memcpy(bad, m, n);
  bad[28 + 2] = 0xff; /* The SA payload claims more than there is. */
  struct pqc_ike_reply untouched;
  memset(&untouched, 0, sizeof(untouched));
  CHECK(!pqc_ike_parse_response(bad, n, spi, &untouched) && !untouched.has_sa);
  memcpy(bad, m, n);
  bad[n - 1] = 0xff; /* The SA is fine, but the notify after it runs past the end: nothing may be kept. */
  bad[n - 6] = 0xff;
  CHECK(!pqc_ike_parse_response(bad, n, spi, &untouched) && !untouched.has_sa && untouched.addke[0] == 0);
  memcpy(bad, m, n);
  bad[19] = 0x08; /* A request, not a response. */
  CHECK(!pqc_ike_parse_response(bad, n, spi, &ike));

  n = ike_response(m, spi, classical, 5, NULL, 0);
  CHECK(pqc_ike_parse_response(m, n, spi, &ike));
  CHECK(ike.integ == 12 && ike.ke == 19 && ike.addke[0] == 0 && !ike.intermediate);
  pqc_ike_assess(&ike, &r);
  CHECK(severity(&r, "ike-pq-key-exchange") == PQC_FAIL && r.verdict == PQC_NOT_READY);
  CHECK(strstr(find(&r, "ike-pq-key-exchange")->text, "IKE_INTERMEDIATE") != NULL);

  n = ike_response(m, spi, pure, 3, NULL, 0);
  CHECK(pqc_ike_parse_response(m, n, spi, &ike));
  pqc_ike_assess(&ike, &r);
  CHECK(severity(&r, "ike-pq-key-exchange") == PQC_PASS && strstr(find(&r, "ike-pq-key-exchange")->text, "ML-KEM-1024 as its only") != NULL);

  const uint16_t no_proposal[] = {IKE_NOTIFY_NO_PROPOSAL_CHOSEN};
  n = ike_response(m, spi, NULL, 0, no_proposal, 1);
  CHECK(pqc_ike_parse_response(m, n, spi, &ike) && !ike.has_sa && ike.error == 14);
  pqc_ike_assess(&ike, &r);
  CHECK(severity(&r, "ike-no-proposal") == PQC_WARN && r.verdict == PQC_INCONCLUSIVE);
  CHECK(strstr(find(&r, "ike-no-proposal")->text, "NO_PROPOSAL_CHOSEN") != NULL);

  const uint16_t invalid_ke[] = {IKE_NOTIFY_INVALID_KE_PAYLOAD};
  n = ike_response(m, spi, NULL, 0, invalid_ke, 1);
  CHECK(pqc_ike_parse_response(m, n, spi, &ike) && ike.invalid_ke_group == 19);

  const uint16_t cookie[] = {IKE_NOTIFY_COOKIE};
  n = ike_response(m, spi, NULL, 0, cookie, 1);
  CHECK(pqc_ike_parse_response(m, n, spi, &ike) && ike.cookie_len == 16 && ike.cookie[0] == 0xcc && ike.error == 0);

  CHECK(strcmp(pqc_ike_transform_name(4, 36), "ML-KEM-768") == 0);
  CHECK(strcmp(pqc_ike_transform_name(7, 37), "ML-KEM-1024") == 0);
  CHECK(strcmp(pqc_ike_transform_name(1, 9999), "unknown") == 0);
}

/* A protected response: header, then an Encrypted payload whose first inner payload is a Notify. */
static size_t ike_protected(unsigned char *m, const unsigned char spi_i[8], const unsigned char spi_r[8], int exchange, uint32_t id, int flags) {
  memcpy(m, spi_i, 8);
  memcpy(m + 8, spi_r, 8);
  m[16] = 46; m[17] = 0x20; m[18] = (unsigned char)exchange; m[19] = (unsigned char)flags;
  for (int i = 0; i < 4; i++)
    m[20 + i] = (unsigned char)(id >> (24 - 8 * i));
  size_t n = 28 + 4 + 40;
  m[24] = 0; m[25] = 0; m[26] = 0; m[27] = (unsigned char)n;
  m[28] = 41; m[29] = 0; m[30] = 0; m[31] = 44;
  memset(m + 32, 0xab, 40);
  return n;
}

static void test_ike_proof(void) {
  const unsigned char spi[8] = {1, 2, 3, 4, 5, 6, 7, 8}, spi_r[8] = {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11};
  unsigned char m[256];
  size_t pos = 0;

  size_t n = ike_protected(m, spi, spi_r, 35, 2, 0x20);
  CHECK(pqc_ike_find_encrypted(m, n, spi, spi_r, 35, 2, &pos) && pos == 28);
  for (size_t cut = 0; cut < n; cut++)
    CHECK(!pqc_ike_find_encrypted(m, cut, spi, spi_r, 35, 2, &pos));
  CHECK(!pqc_ike_find_encrypted(m, n, spi, spi_r, 35, 1, &pos));   /* Another message. */
  CHECK(!pqc_ike_find_encrypted(m, n, spi, spi_r, 43, 2, &pos));   /* Another exchange. */
  CHECK(!pqc_ike_find_encrypted(m, n, spi_r, spi_r, 35, 2, &pos)); /* Someone else's SA. */
  CHECK(!pqc_ike_find_encrypted(m, n, spi, spi, 35, 2, &pos));
  n = ike_protected(m, spi, spi_r, 35, 2, 0x28); /* From an initiator: a request, not our response. */
  CHECK(!pqc_ike_find_encrypted(m, n, spi, spi_r, 35, 2, &pos));
  n = ike_protected(m, spi, spi_r, 35, 2, 0x00);
  CHECK(!pqc_ike_find_encrypted(m, n, spi, spi_r, 35, 2, &pos));
  n = ike_protected(m, spi, spi_r, 35, 2, 0x20);
  m[31] = 40; /* SK ends before the message does: it must be last. */
  CHECK(!pqc_ike_find_encrypted(m, n, spi, spi_r, 35, 2, &pos));
  m[31] = 50; /* Runs past the end. */
  CHECK(!pqc_ike_find_encrypted(m, n, spi, spi_r, 35, 2, &pos));
  n = ike_protected(m, spi, spi_r, 35, 2, 0x20);
  m[16] = 41; /* No SK at all. */
  CHECK(!pqc_ike_find_encrypted(m, n, spi, spi_r, 35, 2, &pos));

  /* Decrypted payloads: Notify (8), then KE (8). */
  const unsigned char inner[] = {34, 0, 0, 8, 0, 0, 0, 24, 0, 0, 0, 8, 0, 36, 0, 0};
  const unsigned char *body = NULL;
  size_t len = 0;
  CHECK(pqc_ike_inner_payload(inner, sizeof(inner), 41, 34, &body, &len) == 1 && body == inner + 12 && len == 4);
  CHECK(pqc_ike_inner_payload(inner, sizeof(inner), 41, 41, &body, &len) == 1 && body == inner + 4 && len == 4);
  CHECK(pqc_ike_inner_payload(inner, sizeof(inner), 41, 39, &body, &len) == 0);
  for (size_t cut = 0; cut < sizeof(inner); cut++)
    CHECK(pqc_ike_inner_payload(inner, cut, 41, 34, &body, &len) == -1);
  unsigned char bad[sizeof(inner)];
  memcpy(bad, inner, sizeof(bad));
  bad[3] = 3; /* Shorter than a payload header. */
  CHECK(pqc_ike_inner_payload(bad, sizeof(bad), 41, 34, &body, &len) == -1);

  /* What the proof does to the assessment. */
  static const uint16_t pq[][2] = {{1, 20}, {2, 6}, {4, 31}, {6, IKE_KE_MLKEM768}};
  static const uint16_t intermediate[] = {IKE_NOTIFY_INTERMEDIATE_EXCHANGE_SUPPORTED};
  struct pqc_ike_reply ike;
  struct pqc_report r;
  n = ike_response(m, spi, pq, 4, intermediate, 1);
  CHECK(pqc_ike_parse_response(m, n, spi, &ike) && memcmp(ike.spi_r, spi_r, 8) == 0);

  pqc_ike_assess(&ike, &r); /* Not tried: the choice is taken at its word. */
  CHECK(severity(&r, "ike-pq-key-exchange") == PQC_PASS && strstr(find(&r, "ike-pq-key-exchange")->text, "protected") == NULL);

  ike.proof = PQC_SSH_PROOF_PROVEN;
  pqc_ike_assess(&ike, &r);
  CHECK(severity(&r, "ike-pq-key-exchange") == PQC_PASS && r.verdict == PQC_KEX_READY && find(&r, "ike-pq-kex-unproven") == NULL);
  CHECK(strstr(find(&r, "ike-pq-key-exchange")->text, "IKE_AUTH response was protected with keys from it") != NULL);

  ike.proof = PQC_SSH_PROOF_UNVERIFIED;
  snprintf(ike.proof_error, sizeof(ike.proof_error), "no answer to IKE_AUTH");
  pqc_ike_assess(&ike, &r);
  CHECK(severity(&r, "ike-pq-key-exchange") == PQC_WARN && r.verdict == PQC_KEX_READY);
  CHECK(strstr(find(&r, "ike-pq-key-exchange")->text, "no answer to IKE_AUTH") != NULL);

  ike.proof = PQC_SSH_PROOF_FAILED;
  snprintf(ike.proof_error, sizeof(ike.proof_error), "the IKE_AUTH response uses the keys from before ML-KEM-768");
  pqc_ike_assess(&ike, &r);
  CHECK(severity(&r, "ike-pq-kex-unproven") == PQC_FAIL && severity(&r, "ike-pq-key-exchange") == PQC_FAIL && r.verdict == PQC_NOT_READY);
  CHECK(strstr(find(&r, "ike-pq-kex-unproven")->text, "keys from before ML-KEM-768") != NULL);
  CHECK(pqc_finding_id_known("ike-pq-kex-unproven"));

  static const uint16_t classical[][2] = {{1, 12}, {2, 5}, {3, 12}, {4, 19}};
  n = ike_response(m, spi, classical, 4, NULL, 0);
  CHECK(pqc_ike_parse_response(m, n, spi, &ike));
  ike.proof = PQC_SSH_PROOF_FAILED; /* Nothing to take away: no second FAIL. */
  pqc_ike_assess(&ike, &r);
  CHECK(find(&r, "ike-pq-kex-unproven") == NULL && severity(&r, "ike-pq-key-exchange") == PQC_FAIL);
}

int main(void) {
  struct tm tm = *gmtime(&(time_t){PQC_CHROME_P256_DEADLINE});
  CHECK(tm.tm_year == 127 && tm.tm_mon == 2 && tm.tm_mday == 15 && tm.tm_hour == 0);
  test_good_site();
  test_no_pq();
  test_tls12_only();
  test_only_obsolete_kyber();
  test_p256_intermediate();
  test_p256_leaf_is_not_a_failure();
  test_private_p256_ca();
  test_incomplete_chain_is_unknown();
  test_chain_that_does_not_verify();
  test_composite_oids();
  test_composite_chain();
  test_mldsa_only_server();
  test_hrr_upgrade();
  test_draft_groups();
  test_gate_parse();
  test_gate_check();
  test_finding_ids_known();
  test_ssh_parse();
  test_ssh_assess();
  test_server_ignores_pq();
  test_legacy_protocols();
  test_cnsa2_server();
  test_nist();
  test_cnsa1_rules();
  test_cnsa2_rules();
  test_weak_groups();
  test_no_certificate();
  test_parse_server_hello();
  test_unanswered();
  test_browser_offer_fails();
  test_addresses();
  test_weak_today();
  test_eu();
  test_http_headers();
  test_lost_connections();
  test_nothing_negotiated();
  test_tls12();
  test_asd();
  test_share_checks();
  test_policy();
  test_certificate_lifetime();
  test_origin();
  test_ike();
  test_ike_proof();
  test_unproven();
  test_ssh_kex_proof();
  test_ssh_host_key_proof();
  test_quic();
  if (failures == 0)
    puts("test_pqc: all tests passed");
  return failures != 0;
}
