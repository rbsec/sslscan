/* Unit tests for the comparison of two scans in baseline.c.  Run from the top directory, with `make check`. */
#include "../baseline.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../json.h"
#include "../summary.h"

#define SAMPLE "tests/baseline_sample.json" /* Made by real scans of servers on localhost. */

static int failures;

#define EXPECT(cond) do { if (!(cond)) { printf("test_baseline.c:%d: FAILED: %s\n", __LINE__, #cond); failures++; } } while (0)

/* JSON with ' for ", to keep the tests readable. */
static struct json *parse(const char *text) {
  char err[128], *copy = malloc(strlen(text) + 1);
  if (copy == NULL)
    exit(1);
  strcpy(copy, text);
  for (char *p = copy; *p; p++)
    if (*p == '\'')
      *p = '"';
  struct json *doc = json_parse(copy, strlen(copy), err, sizeof(err));
  if (doc == NULL) {
    printf("bad test: %s\n  %s\n", err, text);
    exit(1);
  }
  free(copy);
  return doc;
}

static const char *str(const struct json *object, const char *key) {
  const char *s = json_string(json_member(object, key));
  return s ? s : "(null)";
}

static long num(const struct json *object, const char *key) {
  return json_int(json_member(object, key), -1);
}

static const struct json *find_detail(const struct json *host, const char *kind, const char *text) {
  for (const struct json *d = json_first(json_member(host, "details")); d; d = json_next(d))
    if (strcmp(str(d, "kind"), kind) == 0 && strstr(str(d, "text"), text) != NULL)
      return d;
  return NULL;
}

static void show(const struct json *before, const struct json *after) {
  struct json *r = baseline_compare(before, after);
  json_write(stdout, r, 0);
  printf("\n");
  json_free(r);
}

/* Compares two arrays of results with one host in the outcome.  'want' is a list of "kind: text" to find, then NULL. */
static void check(int line, const char *before, const char *after, const char *change, const char *const *want) {
  struct json *b = parse(before), *a = parse(after), *r = baseline_compare(b, a);
  const struct json *host = json_first(json_member(r, "hosts"));
  int ok = host != NULL && json_next(host) == NULL && strcmp(str(host, "change"), change) == 0;
  long reg = strcmp(change, "regressed") == 0, imp = strcmp(change, "improved") == 0, unch = strcmp(change, "unchanged") == 0;
  ok = ok && num(r, "regressions") == reg && num(r, "improvements") == imp && num(r, "unchanged") == unch;
  if (unch)
    ok = ok && json_is_empty(json_member(host, "details"));
  if (!reg)
    ok = ok && find_detail(host, "regressed", "") == NULL;
  for (; ok && want && *want; want++) {
    char kind[16] = "";
    size_t n = strcspn(*want, ":");
    memcpy(kind, *want, n);
    if (find_detail(host, kind, *want + n + 2) == NULL) {
      printf("missing: %s\n", *want);
      ok = 0;
    }
  }
  if (!ok) {
    printf("test_baseline.c:%d: FAILED, expected %s\n", line, change);
    show(b, a);
    failures++;
  }
  json_free(r);
  json_free(a);
  json_free(b);
}
#define CHECK(before, after, change, ...) check(__LINE__, before, after, change, (const char *const[]){__VA_ARGS__, NULL})
#define SAME(before, after) check(__LINE__, before, after, "unchanged", NULL)

#define HEAD "'host': 'a.test', 'port': 443, 'sni': 'a.test', "
#define UP HEAD "'connected': true, 'errors': []"
#define DOWN "[{" HEAD "'connected': false, 'errors': ['refused']}]"
#define VERSIONS "'protocols': {'SSLv2': false, 'SSLv3': false, 'TLSv1.0': false, 'TLSv1.1': false, 'TLSv1.2': true, 'TLSv1.3': true}"
/* A --pqc result with a verdict and any other members. */
#define PQC(verdict, rest) "[{" UP ", " VERSIONS ", 'pqc': {'verdict': '" verdict "'" rest "}}]"
#define FINDINGS(list) ", 'findings': [" list "]"
#define F(id, severity, text) "{'id': '" id "', 'severity': '" severity "', 'text': '" text "'}"
#define GROUPS(list) ", 'groups': [" list "]"
#define HYBRID "{'name': 'X25519MLKEM768', 'id': '0x11ec', 'kind': 'hybrid'}"
#define PURE "{'name': 'MLKEM1024', 'id': '0x0202', 'kind': 'pure'}"
#define CLASSICAL "{'name': 'x25519', 'id': '0x001d', 'kind': 'classical'}"
#define SSH(verdict, rest) "[{" UP ", 'ssh': {'verdict': '" verdict "'" rest "}}]"
#define IKE(verdict, rest) "[{" UP ", 'ike': {'verdict': '" verdict "'" rest "}}]"
#define NORMAL(versions, rest) "[{" UP ", 'protocols': {" versions "}" rest "}]"

static void test_verdicts(void) {
  static const char *const order[] = {"not-ready", "action-required", "key-exchange-ready", "post-quantum"};
  char b[512], a[512];

  for (int i = 0; i < 4; i++)
    for (int k = 0; k < 4; k++) {
      snprintf(b, sizeof(b), "[{" UP ", " VERSIONS ", 'pqc': {'verdict': '%s'}}]", order[i]);
      snprintf(a, sizeof(a), "[{" UP ", " VERSIONS ", 'pqc': {'verdict': '%s'}}]", order[k]);
      check(__LINE__, b, a, k < i ? "regressed" : k > i ? "improved" : "unchanged", NULL);
    }
  /* Losing the result is a regression whatever it was, and so is getting a bad one after that. */
  for (int i = 0; i < 4; i++) {
    snprintf(b, sizeof(b), "[{" UP ", " VERSIONS ", 'pqc': {'verdict': '%s'}}]", order[i]);
    CHECK(b, PQC("inconclusive", ""), "regressed", "regressed: could not be assessed");
    CHECK(b, DOWN, "regressed", "regressed: could not be assessed: it can't be reached");
    CHECK(b, "[{" UP "}]", "regressed", "regressed: could not be assessed: this scan has no result");
    CHECK(b, PQC("splendid", ""), "regressed", "regressed: could not be assessed");
    CHECK(b, "[{" UP ", " VERSIONS "}]", "regressed", "regressed: could not be assessed: it was not tested this time");
    CHECK(PQC("inconclusive", ""), b, i < 2 ? "regressed" : "improved", i < 2 ? "regressed: this may be worse" : "improved: could not be assessed before");
    CHECK(DOWN, b, i < 2 ? "regressed" : "improved", i < 2 ? "regressed: this may be worse" : "improved: could not be assessed before");
  }
  SAME(DOWN, DOWN);
  SAME(PQC("inconclusive", ""), PQC("inconclusive", ""));
  CHECK(PQC("inconclusive", ""), DOWN, "regressed", "regressed: it can't be reached");
  CHECK(DOWN, PQC("inconclusive", ""), "changed", "changed: inconclusive");
  /* This run says it has a verdict, but not that it connected. */
  CHECK(PQC("post-quantum", ""), "[{" HEAD "'pqc': {'verdict': 'post-quantum'}}]", "regressed", "regressed: could not be assessed");
}

static void test_findings(void) {
#define ONE(list) PQC("action-required", FINDINGS(list))
  const char *none = ONE("");
  CHECK(none, ONE(F("x", "fail", "bad")), "regressed", "regressed: New fail finding x: bad");
  CHECK(none, ONE(F("x", "warn", "bad")), "regressed", "regressed: New warn finding x: bad");
  CHECK(none, ONE(F("x", "info", "hm")), "changed", "changed: x is now reported (info)");
  SAME(none, ONE(F("x", "pass", "good")));
  CHECK(ONE(F("x", "fail", "bad")), none, "improved", "improved: x is no longer reported (it was fail)");
  CHECK(ONE(F("x", "warn", "bad")), none, "improved", "improved: x is no longer reported (it was warn)");
  CHECK(ONE(F("x", "info", "hm")), none, "changed", "changed: x is no longer reported");
  CHECK(ONE(F("x", "pass", "good")), none, "regressed", "regressed: x passed before");

  static const char *const order[] = {"pass", "info", "warn", "fail"};
  char b[512], a[512], want[64];
  for (int i = 0; i < 4; i++)
    for (int k = 0; k < 4; k++) {
#define FORMAT "[{" UP ", 'pqc': {'verdict': 'action-required', 'findings': [{'id': 'x', 'severity': '%s', 'text': 't'}]}}]"
      snprintf(b, sizeof(b), FORMAT, order[i]);
      snprintf(a, sizeof(a), FORMAT, order[k]);
      snprintf(want, sizeof(want), "%s: x went from %s to %s", k > i ? "regressed" : "improved", order[i], order[k]);
      if (i == k)
        SAME(b, a);
      else
        CHECK(b, a, k > i ? "regressed" : "improved", want);
    }

  /* A severity that can't be read counts as a pass before, and as a fail now. */
  CHECK(ONE(F("x", "fial", "t")), ONE(F("x", "warn", "t")), "regressed", "regressed: x went from pass to warn");
  CHECK(ONE(F("x", "warn", "t")), ONE(F("x", "fial", "t")), "regressed", "regressed: x went from warn to fail");
  CHECK(ONE("{'id': 'x'}"), ONE(F("x", "info", "t")), "regressed", "regressed: x went from pass to info");
  /* The file says nothing about findings, but has a verdict. */
  CHECK(PQC("action-required", ""), ONE(F("x", "warn", "t")), "regressed", "regressed: New warn finding x");

  /* Both at once. */
  CHECK(ONE(F("x", "fail", "t")), ONE(F("y", "warn", "t")), "regressed", "regressed: New warn finding y", "improved: x is no longer reported");

  /* The same id more than once. */
  SAME(ONE(F("x", "warn", "one") "," F("x", "info", "two")), ONE(F("x", "info", "two") "," F("x", "warn", "one")));
  CHECK(ONE(F("x", "warn", "one")), ONE(F("x", "warn", "one") "," F("x", "warn", "two")), "regressed", "regressed: x is reported more often as warn or worse (2, before 1)");
  CHECK(ONE(F("x", "warn", "one") "," F("x", "warn", "two")), ONE(F("x", "warn", "one")), "improved", "improved: less often");
  CHECK(ONE(F("x", "warn", "one") "," F("x", "pass", "two")), ONE(F("x", "warn", "one") "," F("x", "info", "two")), "regressed", "regressed: x is reported more often as info or worse");
  CHECK(ONE(F("x", "fail", "one") "," F("x", "pass", "two")), ONE(F("x", "warn", "one") "," F("x", "warn", "two")), "regressed",
        "regressed: more often as warn or worse (2, before 1)", "improved: x went from fail to warn");
  CHECK(ONE(F("x", "fail", "one") "," F("x", "pass", "two")), ONE(F("x", "fail", "one")), "regressed", "regressed: x passed before");
  CHECK(ONE(F("x", "warn", "for A")  "," F("x", "warn", "for B")), ONE(F("x", "warn", "for C") "," F("x", "warn", "for B")), "changed", "changed: x (warn) changed: for C");
#undef ONE
}

static void test_noise(void) {
#define TEXT(text) PQC("key-exchange-ready", FINDINGS(F("x", "warn", text)))
  SAME(TEXT("due soon (90 days left)"), TEXT("due soon (9 days left)"));
  SAME(TEXT("accepted: a, b c"), TEXT("accepted: c, a b"));
  CHECK(TEXT("CA one is weak"), TEXT("CA two is weak"), "changed", "changed: CA two");
  CHECK(TEXT("accepted: P-256"), TEXT("accepted: P-256, P-521"), "changed", "changed: P-521");
#undef TEXT
  SAME("[{" UP ", 'started': '2026-01-01T00:00:00Z', 'pqc': {'verdict': 'not-ready', 'policy': {'id': 'nist', 'requirements': [{'status': 'due', 'days_left': 100}]},"
       " 'groups': [" CLASSICAL ", " HYBRID "], 'server': 'nginx/1.1', 'addresses': [{'ip': '192.0.2.1'}]}}]",
       "[{" UP ", 'started': '2026-02-02T00:00:00Z', 'pqc': {'verdict': 'not-ready', 'policy': {'id': 'nist', 'requirements': [{'status': 'due', 'days_left': 70}]},"
       " 'groups': [" HYBRID ", " CLASSICAL "], 'server': 'nginx/1.2', 'addresses': [{'ip': '192.0.2.2'}]}}]");
  SAME(SSH("not-ready", ", 'macs': ['a', 'b', 'b']"), SSH("not-ready", ", 'macs': ['b', 'a']"));
}

static void test_algorithms(void) {
#define G(list) PQC("action-required", GROUPS(list))
  CHECK(G(HYBRID "," PURE), G(PURE), "regressed", "regressed: Key exchange groups no longer accepted: X25519MLKEM768");
  CHECK(G(HYBRID "," PURE), G(HYBRID), "regressed", "regressed: no longer accepted: MLKEM1024");
  CHECK(G(HYBRID), G(""), "regressed", "regressed: X25519MLKEM768");
  CHECK(G(HYBRID), PQC("action-required", ""), "regressed", "regressed: X25519MLKEM768");
  CHECK(G(PURE), G(HYBRID "," PURE), "improved", "improved: newly accepted: X25519MLKEM768");
  CHECK(G(HYBRID "," CLASSICAL), G(HYBRID), "changed", "changed: no longer accepted: x25519");
  CHECK(G(HYBRID), G("{'name': 'X25519MLKEM768', 'id': '0x11ec', 'kind': 'unproven'}"), "regressed", "regressed: no longer accepted: X25519MLKEM768", "regressed: newly accepted: unproven X25519MLKEM768");
  CHECK(G("{'name': 'X25519MLKEM768', 'id': '0x11ec', 'kind': 'unproven'}"), G(HYBRID), "improved", "improved: newly accepted: X25519MLKEM768");
  /* A draft group may go once there is a standard one. */
#define DRAFT "{'name': 'MLKEM512X25519', 'id': '0x11ea', 'kind': 'draft'}"
#define KYBER "{'name': 'X25519Kyber768Draft00', 'id': '0x6399', 'kind': 'obsolete'}"
  CHECK(G(DRAFT), G(CLASSICAL), "regressed", "regressed: MLKEM512X25519");
  CHECK(G(DRAFT), G(HYBRID), "improved", "changed: MLKEM512X25519", "improved: X25519MLKEM768");
  CHECK(G(HYBRID "," KYBER), G(HYBRID), "improved", "improved: X25519Kyber768Draft00");
  CHECK(G(HYBRID), G(HYBRID "," KYBER), "regressed", "regressed: X25519Kyber768Draft00");
  /* Without a kind or an id, the name is enough. */
  CHECK(G("{'name': 'X25519MLKEM768'}"), G(""), "regressed", "regressed: X25519MLKEM768");
#undef G

  /* SSH */
#define KEX(name) "{'name': '" name "', 'kind': '?'}"
#define S(list) SSH("key-exchange-ready", ", 'key_exchange': [" list "]")
#define M768 KEX("mlkem768x25519-sha256")
#define M1024 KEX("mlkem1024nistp384-sha384")
#define SNTRUP KEX("sntrup761x25519-sha512")
  CHECK(S(M768 "," M1024), S(M768), "regressed", "regressed: SSH key exchange methods no longer accepted: mlkem1024nistp384-sha384");
  CHECK(S(SNTRUP), S(M768), "improved", "changed: sntrup761", "improved: mlkem768");
  CHECK(S(SNTRUP), S(KEX("curve25519-sha256")), "regressed", "regressed: sntrup761");
  CHECK(S(M768), S(M768 "," KEX("diffie-hellman-group14-sha1")), "regressed", "regressed: newly accepted: diffie-hellman-group14-sha1");
  CHECK(S(M768 "," KEX("diffie-hellman-group14-sha1")), S(M768), "improved", "improved: no longer accepted: diffie-hellman-group14-sha1");
  CHECK(SSH("post-quantum", ", 'host_keys': [" KEX("ssh-mldsa-87") "," KEX("ssh-ed25519") "]"), SSH("post-quantum", ", 'host_keys': [" KEX("ssh-ed25519") "]"),
        "regressed", "regressed: SSH host keys no longer offered: ssh-mldsa-87");
  CHECK(SSH("post-quantum", ", 'ciphers': ['a']"), SSH("post-quantum", ", 'ciphers': ['a', '3des-cbc']"), "changed", "changed: SSH ciphers newly accepted: 3des-cbc");
  /* More names than fit. */
  CHECK(SSH("post-quantum", ", 'macs': ['a']"), SSH("post-quantum", ", 'macs': ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i']"), "changed", "changed: b, c, d, e, f, g and 2 more");

  /* Certificates */
#define CHAIN(trusted, error, key) ", 'chains': [{'client': 'browsers', 'trusted': " trusted ", 'verify_error': " error ", 'certificates': [{'key': '" key "', 'signature': 's'}]}]"
#define C(trusted, error, key) PQC("post-quantum", CHAIN(trusted, error, key))
  CHECK(C("true", "null", "EC P-384"), C("false", "null", "EC P-384"), "regressed", "regressed: without a trusted root");
  CHECK(C("true", "null", "EC P-384"), C("true", "'expired'", "EC P-384"), "regressed", "regressed: does not verify");
  CHECK(C("false", "null", "EC P-384"), C("true", "null", "EC P-384"), "improved", "improved: without a trusted root");
  CHECK(C("true", "null", "RSA 3072"), C("true", "null", "RSA 2048"), "changed", "changed: newly served: RSA 2048 key", "changed: no longer served: RSA 3072 key");
  /* No chain could be read: that is not a better one. */
  CHECK(C("false", "null", "EC P-384"), PQC("post-quantum", ", 'chains': []"), "changed", "changed: Certificates not seen this time");
}

static void test_proofs(void) {
#define P(result) SSH("key-exchange-ready", ", 'kex_proofs': [{'kex': 'mlkem768x25519-sha256', 'result': " result "}]")
  CHECK(P("'proven'"), P("'failed'"), "regressed", "regressed: was proven before, and now failed");
  CHECK(P("'proven'"), P("'unverified'"), "regressed", "regressed: was proven before, and now could not be verified");
  CHECK(P("'proven'"), P("'untested'"), "regressed", "regressed: was proven before");
  CHECK(P("'proven'"), P("7"), "regressed", "regressed: was proven before");
  CHECK(P("'proven'"), SSH("key-exchange-ready", ""), "regressed", "regressed: was not tested this time");
  CHECK(P("'unverified'"), P("'failed'"), "regressed", "regressed: now failed");
  CHECK(P("[]"), P("'unverified'"), "regressed", "regressed: now could not be verified"); /* Unreadable, so it may have been proven. */
  CHECK(P("'failed'"), P("'unverified'"), "changed", "changed: now could not be verified");
  CHECK(P("'failed'"), P("'proven'"), "improved", "improved: was proven");
  CHECK(P("'failed'"), SSH("key-exchange-ready", ""), "changed", "changed: not tested this time");
  SAME(P("'proven'"), P("'proven'"));
  CHECK(SSH("post-quantum", ", 'host_key_proof': {'host_key': 'k', 'result': 'proven'}"), SSH("post-quantum", ", 'host_key_proof': {'host_key': 'k', 'result': 'failed'}"),
        "regressed", "regressed: exchange with k was proven");

  /* IKEv2, where the proof is asked for with --ike-prove. */
#define KEX1(name) ", 'encryption': 'AES-GCM-16-256', 'key_exchange': 'Curve25519', 'additional_key_exchanges': [{'number': 1, 'name': '" name "'}]"
#define PROOF(result) ", 'kex_proof': {'kex': 'ML-KEM-768', 'result': '" result "'}"
#define PLAIN KEX1("ML-KEM-768") FINDINGS(F("ike-pq-key-exchange", "pass", "ok"))
#define LIAR KEX1("ML-KEM-768") PROOF("failed") FINDINGS(F("ike-pq-kex-unproven", "fail", "broken") "," F("ike-pq-key-exchange", "fail", "none"))
  const char *plain = IKE("key-exchange-ready", PLAIN), *liar = IKE("not-ready", LIAR);
  const char *proven = IKE("key-exchange-ready", PROOF("proven") PLAIN);
  CHECK(plain, liar, "changed", "changed: because of tests that the earlier scan did not run", "changed: ike-pq-kex-unproven was not tested before. It is now fail");
  CHECK(liar, plain, "changed", "changed: because some tests were not run this time");
  CHECK(proven, liar, "regressed", "regressed: The verdict went from", "regressed: was proven before, and now failed", "regressed: New fail finding ike-pq-kex-unproven");
  CHECK(proven, plain, "regressed", "regressed: not tested this time");
  SAME(plain, proven);
  CHECK(proven, IKE("not-ready", ", 'key_exchange': 'ECP-256'" FINDINGS(F("ike-pq-key-exchange", "fail", "none"))), "regressed",
        "regressed: ML-KEM-768 is no longer chosen", "regressed: ike-pq-key-exchange went from pass to fail", "regressed: The verdict went from", "changed: newly chosen: key exchange ECP-256");
  CHECK(IKE("key-exchange-ready", KEX1("ML-KEM-1024")), IKE("key-exchange-ready", KEX1("ML-KEM-768")), "regressed", "regressed: ML-KEM-1024 is no longer chosen, only ML-KEM-768");
  CHECK(IKE("key-exchange-ready", KEX1("ML-KEM-768")), IKE("key-exchange-ready", KEX1("ML-KEM-1024")), "improved", "improved: ML-KEM-1024 is now chosen");
  /* A responder that doesn't answer has a result, but no connection. */
  const char *silent = "[{" HEAD "'connected': false, 'ike': {'verdict': 'inconclusive'}}]";
  CHECK(plain, silent, "regressed", "regressed: could not be assessed");
  SAME(silent, silent);
  CHECK(IKE("inconclusive", ""), silent, "regressed", "regressed: no longer answers");
}

static void test_guidance(void) {
#define MET(met) PQC("key-exchange-ready", ", 'profiles': {'cnsa-2.0': {'name': 'CNSA 2.0', 'met': " met ", 'missing': 'a thing'}}")
  CHECK(MET("'yes'"), MET("'no'"), "regressed", "regressed: No longer meets: CNSA 2.0 - a thing");
  CHECK(MET("'yes'"), MET("'unknown'"), "regressed", "regressed: No longer known to meet: CNSA 2.0");
  CHECK(MET("'yes'"), MET("null"), "regressed", "regressed: CNSA 2.0");
  CHECK(MET("'yes'"), PQC("key-exchange-ready", ""), "regressed", "regressed: cnsa-2.0");
  CHECK(MET("'no'"), MET("'yes'"), "improved", "improved: Now meets: CNSA 2.0");
  CHECK(MET("'unknown'"), MET("'yes'"), "improved", "improved: Now meets: CNSA 2.0");
  CHECK(MET("'unknown'"), MET("'no'"), "changed", "changed: now known not to be met");
  CHECK(MET("'no'"), MET("'unknown'"), "changed", "changed: could not be checked");
  SAME(MET("'no'"), MET("'no'"));
}

/* Tests that only one of the scans was asked to do. */
static void test_options(void) {
#define QUIC_FAIL ", 'quic': {'answered': true, 'group': 'x25519'}" FINDINGS(F("quic-pq-key-exchange", "fail", "classical"))
#define QUIC_PASS ", 'quic': {'answered': true, 'group': 'X25519MLKEM768'}" FINDINGS(F("quic-pq-key-exchange", "pass", "ok"))
#define QUIC_NONE ", 'quic': {'answered': false, 'group': null}" FINDINGS(F("quic-pq-key-exchange", "info", "no answer"))
  const char *without = PQC("key-exchange-ready", FINDINGS("")), *fail = PQC("action-required", QUIC_FAIL), *pass = PQC("key-exchange-ready", QUIC_PASS);
  CHECK(without, fail, "changed", "changed: verdict went from key-exchange-ready to action-required because of tests that the earlier scan did not run",
        "changed: quic-pq-key-exchange was not tested before. It is now fail");
  CHECK(without, pass, "changed", "changed: was not tested before. It is now pass");
  CHECK(pass, fail, "regressed", "regressed: The verdict", "regressed: quic-pq-key-exchange went from pass to fail");
  CHECK(pass, without, "regressed", "regressed: quic-pq-key-exchange passed before, but was not tested this time");
  CHECK(fail, without, "changed", "changed: because some tests were not run", "changed: quic-pq-key-exchange was fail before, but was not tested");
  CHECK(fail, PQC("action-required", QUIC_NONE), "changed", "changed: quic-pq-key-exchange went from fail to info, but this scan could not check everything");
  CHECK(pass, PQC("key-exchange-ready", QUIC_NONE), "regressed", "regressed: went from pass to info");
  /* Another new failure is not excused by the new test. */
  CHECK(without, PQC("action-required", ", 'quic': {}" FINDINGS(F("quic-pq-key-exchange", "fail", "t") "," F("p256-ca", "fail", "t"))), "regressed",
        "regressed: The verdict", "regressed: New fail finding p256-ca");
  CHECK(without, PQC("not-ready", QUIC_FAIL), "regressed", "regressed: The verdict");
  /* A damaged "quic" is still a sign that it was tested. */
  CHECK(PQC("key-exchange-ready", ", 'quic': null" FINDINGS("")), fail, "regressed", "regressed: New fail finding quic-pq-key-exchange");

#define ORIGIN(severity, answered) ", 'origin': {'answered': " answered "}" FINDINGS(F("origin-pq-key-exchange", severity, "t"))
  CHECK(without, PQC("action-required", ORIGIN("fail", "true")), "changed", "changed: origin-pq-key-exchange was not tested before");
  CHECK(PQC("action-required", ORIGIN("fail", "true")), PQC("action-required", ORIGIN("info", "false")), "changed", "changed: could not check everything");

#define POLICY(id, status) ", 'policy': {'id': '" id "', 'requirements': [{'profile': 'p', 'status': '" status "'}]}"
#define DUE(severity) FINDINGS(F("policy-deadline", severity, "due (9 days left)"))
  CHECK(PQC("key-exchange-ready", POLICY("nist", "due") DUE("info")), PQC("action-required", POLICY("cnsa2", "overdue") DUE("fail")), "changed",
        "changed: used another --policy (nist)", "changed: because of tests");
  CHECK(PQC("key-exchange-ready", POLICY("nist", "due") DUE("warn")), PQC("action-required", POLICY("nist", "overdue") DUE("fail")), "regressed",
        "regressed: policy-deadline went from warn to fail");
  CHECK(PQC("action-required", POLICY("nist", "overdue") DUE("fail")), PQC("action-required", POLICY("nist", "unknown") DUE("info")), "changed", "changed: could not check everything");

  /* A normal scan first, and --pqc later. */
  CHECK("[{" UP ", " VERSIONS ", 'ciphers': [], 'groups': [" HYBRID "]}]", PQC("not-ready", GROUPS(CLASSICAL) FINDINGS(F("x", "fail", "t"))), "regressed",
        "regressed: X25519MLKEM768", "changed: was not tested before");
  CHECK("[{" UP ", " VERSIONS ", 'groups': [{'id': '0x0017', 'strength': 'good'}]}]", PQC("not-ready", GROUPS(CLASSICAL) FINDINGS(F("x", "fail", "t"))), "changed",
        "changed: was not tested before. The verdict is now not-ready");

  /* Tests without an answer prove nothing. */
#define INCOMPLETE F("incomplete", "warn", "3 tests got no answer")
  CHECK(PQC("action-required", FINDINGS(INCOMPLETE "," F("x", "fail", "t"))), PQC("key-exchange-ready", FINDINGS(INCOMPLETE)), "changed",
        "changed: x is no longer reported (it was fail), but", "changed: but some tests got no answer");
  /* What an inconclusive scan misses is not listed, but what it found is. */
  CHECK(PQC("key-exchange-ready", GROUPS(HYBRID) FINDINGS(F("p", "pass", "t") "," F("w", "warn", "t"))), PQC("inconclusive", GROUPS("") FINDINGS(F("x", "fail", "t"))), "regressed",
        "regressed: could not be assessed", "regressed: New fail finding x");
  /* Recovering from it is not a regression because of warnings that were there all along. */
  CHECK(PQC("inconclusive", FINDINGS("")), PQC("key-exchange-ready", FINDINGS(F("x", "warn", "t"))), "improved", "changed: x (warn) could not be tested before");
  CHECK(DOWN, PQC("key-exchange-ready", FINDINGS(F("x", "warn", "t"))), "improved", "changed: x (warn) could not be tested before");
  CHECK(DOWN, SSH("key-exchange-ready", FINDINGS(F("x", "fail", "t"))), "regressed", "regressed: New fail finding x");
  /* TLSv1.2 takes the finding about it along. */
  CHECK(PQC("key-exchange-ready", FINDINGS(F("tls12-p384", "pass", "t"))),
        NORMAL("'SSLv2': false, 'SSLv3': false, 'TLSv1.0': false, 'TLSv1.1': false, 'TLSv1.2': false, 'TLSv1.3': true", ", 'pqc': {'verdict': 'key-exchange-ready', 'findings': []}"),
        "changed", "changed: TLSv1.2 is now disabled");
}

static void test_normal(void) {
#define V(ssl3, tls10, tls12, tls13) "'SSLv3': " ssl3 ", 'TLSv1.0': " tls10 ", 'TLSv1.2': " tls12 ", 'TLSv1.3': " tls13
#define MODERN V("false", "false", "true", "true")
  const char *modern = NORMAL(MODERN, "");
  SAME(modern, modern);
  CHECK(modern, NORMAL(V("false", "true", "true", "true"), ""), "regressed", "regressed: Old protocol versions now enabled: TLSv1.0");
  CHECK(NORMAL(V("true", "true", "true", "true"), ""), modern, "improved", "improved: now disabled: SSLv3, TLSv1.0");
  CHECK(modern, NORMAL(V("false", "false", "true", "false"), ""), "regressed", "regressed: TLSv1.3 is no longer enabled");
  CHECK(NORMAL(V("false", "false", "true", "false"), ""), modern, "improved", "improved: TLSv1.3 is now enabled");
  CHECK(modern, NORMAL(V("false", "false", "false", "true"), ""), "changed", "changed: TLSv1.2 is now disabled");
  CHECK(modern, DOWN, "regressed", "regressed: could not be assessed");
  CHECK(DOWN, modern, "improved", "improved: now answers");
  CHECK(DOWN, NORMAL(V("false", "true", "true", "true"), ""), "regressed", "regressed: now enabled: TLSv1.0");
  /* Everything refused: the old versions aren't known to be off. */
  CHECK(NORMAL(V("true", "true", "true", "true"), ""), NORMAL(V("false", "false", "false", "false"), ""), "regressed", "regressed: could not be assessed");
  /* Versions left out with an option such as --tls13, then and now. */
  CHECK(NORMAL("'TLSv1.3': true", ""), NORMAL(V("true", "false", "true", "true"), ""), "changed", "changed: enabled, but not tested before: SSLv3");
  CHECK(modern, NORMAL("'TLSv1.3': true", ""), "regressed", "regressed: disabled before, but not tested this time: SSLv3, TLSv1.0");
  /* A value of the wrong type isn't true. */
  CHECK(NORMAL("'SSLv3': 'true', 'TLSv1.3': true", ""), NORMAL("'SSLv3': true, 'TLSv1.3': true", ""), "regressed", "regressed: SSLv3");

#define N(rest) NORMAL(MODERN, ", " rest)
#define BLEED(v) N("'heartbleed': [{'protocol': 'TLSv1.2', 'vulnerable': false}, {'protocol': 'TLSv1.1', 'vulnerable': " v "}]")
  CHECK(BLEED("false"), BLEED("true"), "regressed", "regressed: Now vulnerable to Heartbleed");
  CHECK(BLEED("true"), BLEED("false"), "improved", "improved: No longer vulnerable to Heartbleed");
  CHECK(modern, BLEED("true"), "changed", "changed: not tested before");
  CHECK(BLEED("true"), modern, "changed", "changed: Checks not made this time: Heartbleed");
  CHECK(N("'compression': false"), N("'compression': true"), "regressed", "regressed: CRIME");
  CHECK(N("'renegotiation': {'supported': true, 'secure': true}"), N("'renegotiation': {'supported': true, 'secure': false}"), "regressed", "regressed: insecure renegotiation");
  SAME(N("'renegotiation': {'supported': true, 'secure': true}"), N("'renegotiation': {'supported': false, 'secure': false}"));
  CHECK(N("'fallback_scsv': true"), N("'fallback_scsv': false"), "regressed", "regressed: Fallback SCSV");

#define SUITE(name, strength) "{'protocol': 'TLSv1.2', 'status': 'accepted', 'name': '" name "', 'strength': '" strength "'}"
  CHECK(N("'ciphers': [" SUITE("A", "strong") "]"), N("'ciphers': [" SUITE("A", "strong") "," SUITE("RC4-MD5", "weak") "]"), "regressed", "regressed: newly accepted: TLSv1.2 RC4-MD5");
  CHECK(N("'ciphers': [" SUITE("A", "strong") "]"), N("'ciphers': [" SUITE("A", "strong") "," SUITE("B", "strong") "]"), "changed", "changed: newly accepted: TLSv1.2 B");
  CHECK(N("'ciphers': [" SUITE("A", "strong") "," SUITE("RC4-MD5", "weak") "]"), N("'ciphers': [" SUITE("A", "strong") "]"), "improved", "improved: RC4-MD5");
  CHECK(N("'ciphers': [" SUITE("RC4-MD5", "weak") "]"), N("'ciphers': []"), "changed", "changed: not seen this time: TLSv1.2 RC4-MD5");
  CHECK(modern, N("'ciphers': [" SUITE("RC4-MD5", "weak") "]"), "changed", "changed: not tested before: TLSv1.2 RC4-MD5");
  CHECK(N("'groups': [" HYBRID "]"), N("'groups': [{'id': '0x0017', 'name': 'secp256r1 (NIST P-256)'}]"), "regressed", "regressed: X25519MLKEM768", "changed: newly accepted: secp256r1");
#define CERT(expired, bits) N("'certificates': [{'expired': " expired ", 'not_yet_valid': false, 'signature_algorithm': 's', 'key': {'type': 'RSA', 'bits': " bits "}}]")
  CHECK(CERT("false", "2048"), CERT("true", "2048"), "regressed", "regressed: an expired certificate");
  CHECK(CERT("false", "3072"), CERT("false", "2048"), "changed", "changed: newly served: RSA 2048 key");
}

#define HOST(name, port, rest) "{'host': '" name "', 'port': " port ", 'sni': '" name "', 'connected': " rest "}"
#define READY "true, 'pqc': {'verdict': 'key-exchange-ready'}"
#define NOT_READY "true, 'pqc': {'verdict': 'not-ready'}"

static void test_matching(void) {
  struct json *b = parse("[" HOST("gone", "443", READY) "," HOST("same", "443", READY) "," HOST("worse", "443", READY) "]");
  struct json *a = parse("[" HOST("worse", "443", NOT_READY) "," HOST("new", "443", NOT_READY) "," HOST("same", "443", READY) "]");
  struct json *r = baseline_compare(b, a);
  static const char *const want[][5] = {
    {"worse", "regressed", "key-exchange-ready", "not-ready", "regressed"}, {"new", "added", "(null)", "not-ready", "changed"},
    {"same", "unchanged", "key-exchange-ready", "key-exchange-ready", NULL}, {"gone", "removed", "key-exchange-ready", "(null)", "changed"}};
  const struct json *h = json_first(json_member(r, "hosts"));
  for (size_t i = 0; i < 4; i++, h = json_next(h)) { /* In the order of the scan, then the removed ones. */
    EXPECT(strcmp(str(h, "host"), want[i][0]) == 0 && strcmp(str(h, "change"), want[i][1]) == 0);
    EXPECT(strcmp(str(h, "before"), want[i][2]) == 0 && strcmp(str(h, "after"), want[i][3]) == 0);
    EXPECT(num(h, "port") == 443 && strcmp(str(h, "protocol"), "tls") == 0);
    EXPECT(want[i][4] ? find_detail(h, want[i][4], "") != NULL : json_is_empty(json_member(h, "details")));
  }
  EXPECT(h == NULL && num(r, "regressions") == 1 && num(r, "improvements") == 0 && num(r, "unchanged") == 1);
  json_free(r);
  json_free(a);
  json_free(b);

  CHECK("[]", DOWN, "added", "changed: could not be assessed");
  CHECK(DOWN, "[]", "removed", "changed: Not in this scan");
  /* Host names ignore case, and a missing SNI name is the host. */
  CHECK("[{'host': 'A.Test', 'port': 443, 'connected': true, 'pqc': {'verdict': 'post-quantum'}}]", PQC("not-ready", ""), "regressed", "regressed: The verdict");

  /* An SSH server that is down has no "ssh" result.  It must not look like one host removed and another added. */
  CHECK(SSH("key-exchange-ready", ""), DOWN, "regressed", "regressed: can't be reached");
  CHECK(DOWN, SSH("key-exchange-ready", ""), "improved", "improved: could not be assessed before");
  b = parse(SSH("key-exchange-ready", ""));
  a = parse(DOWN);
  r = baseline_compare(b, a);
  EXPECT(strcmp(str(json_first(json_member(r, "hosts")), "protocol"), "ssh") == 0);
  json_free(r);
  json_free(a);
  json_free(b);

  /* Port, SNI name and protocol tell hosts apart. */
#define TWO(before, after) do { \
    struct json *x = parse(before), *y = parse(after), *z = baseline_compare(x, y); \
    const struct json *first = json_first(json_member(z, "hosts")); \
    EXPECT(strcmp(str(first, "change"), "added") == 0 && strcmp(str(json_next(first), "change"), "removed") == 0 && json_next(json_next(first)) == NULL); \
    EXPECT(num(z, "regressions") == 0 && num(z, "unchanged") == 0); \
    json_free(z); json_free(y); json_free(x); } while (0)
  TWO("[" HOST("a", "443", READY) "]", "[" HOST("a", "444", READY) "]");
  TWO("[{'host': 'a', 'port': 1, 'sni': 'x'}]", "[{'host': 'a', 'port': 1, 'sni': 'y'}]");
  TWO(SSH("not-ready", ""), PQC("not-ready", ""));
}

static void test_duplicates(void) {
#define GOOD_ONE HOST("a", "1", READY)
#define BAD_ONE HOST("a", "1", NOT_READY)
#define DOWN_ONE HOST("a", "1", "false")
  static const struct {
    const char *before, *after;
    long hosts, regressions, unchanged;
  } cases[] = {
    /* The best of the earlier results counts, in any order. */
    {"[" GOOD_ONE "," BAD_ONE "]", "[" BAD_ONE "]", 1, 1, 0},
    {"[" BAD_ONE "," GOOD_ONE "]", "[" BAD_ONE "]", 1, 1, 0},
    {"[" DOWN_ONE "," GOOD_ONE "]", "[" GOOD_ONE "]", 1, 0, 1},
    /* Every result of this scan is compared. */
    {"[" GOOD_ONE "]", "[" GOOD_ONE "," BAD_ONE "]", 2, 1, 1},
    {"[" GOOD_ONE "]", "[" DOWN_ONE "," GOOD_ONE "]", 2, 1, 1},
    {"[" GOOD_ONE "," GOOD_ONE "]", "[" GOOD_ONE "," GOOD_ONE "]", 2, 0, 2},
    {"[" DOWN_ONE "," DOWN_ONE "]", "[" DOWN_ONE "," DOWN_ONE "]", 1, 0, 1},
    /* With the same verdict, the one with fewer problems counts. */
    {"[{" UP ", 'pqc': {'verdict': 'action-required', 'findings': [" F("x", "fail", "t") "," F("y", "fail", "t") "]}},"
     "{" UP ", 'pqc': {'verdict': 'action-required', 'findings': [" F("x", "fail", "t") "]}}]",
     PQC("action-required", FINDINGS(F("x", "fail", "t") "," F("y", "fail", "t"))), 1, 1, 0},
    /* Two protocols on one port, and neither answers. */
    {"[{" UP ", 'ssh': {'verdict': 'not-ready'}}, {" UP ", 'pqc': {'verdict': 'not-ready'}}]", DOWN, 2, 2, 0},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    struct json *b = parse(cases[i].before), *a = parse(cases[i].after), *r = baseline_compare(b, a);
    long n = 0;
    for (const struct json *h = json_first(json_member(r, "hosts")); h; h = json_next(h))
      n++;
    if (n != cases[i].hosts || num(r, "regressions") != cases[i].regressions || num(r, "unchanged") != cases[i].unchanged) {
      printf("test_baseline.c: duplicate case %lu FAILED\n", (unsigned long)i);
      show(b, a);
      failures++;
    }
    json_free(r);
    json_free(a);
    json_free(b);
  }
}

static char *print(const struct json *r, int colour) {
  static char out[8192];
  FILE *f = tmpfile();
  if (f == NULL)
    exit(1);
  baseline_print(f, r, colour);
  if (fseek(f, 0, SEEK_SET) != 0)
    exit(1);
  out[fread(out, 1, sizeof(out) - 1, f)] = '\0';
  fclose(f);
  return out;
}

static void test_print(void) {
  struct json *b = parse("[{'host': '::1', 'port': 443, 'connected': true, 'pqc': {'verdict': 'post-quantum', 'findings': [{'id': '\\u001b[31mred\\n', 'severity': 'fail'}]}}, "
                         "{'host': 'x\\u001b]0;title\\u0007', 'port': 1}, " HOST("same", "1", READY) "]");
  struct json *a = parse("[{'host': '::1', 'port': 443, 'connected': true, 'pqc': {'verdict': 'not-ready', 'findings': []}}, " HOST("same", "1", READY) "," HOST("new", "1", READY) "]");
  struct json *r = baseline_compare(b, a);
  char *out = print(r, 0);
  EXPECT(strstr(out, "Compared with the earlier scan: 1 regressed, 1 added, 1 removed, 1 unchanged\n") == out);
  EXPECT(strstr(out, "  [::1]:443 (tls)  post-quantum -> not-ready\n    - The verdict went from post-quantum to not-ready\n") != NULL);
  EXPECT(strstr(out, "  new:1 (tls)  no verdict -> key-exchange-ready\n") != NULL);
  EXPECT(strstr(out, "same") == NULL);
  EXPECT(strstr(out, "\\u001b[31mred\\n is no longer reported") != NULL && strstr(out, "x\\u001b]0;title") != NULL);
  EXPECT(strchr(out, '\033') == NULL && strchr(out, '\a') == NULL);
  out = print(r, 1);
  EXPECT(strstr(out, "\033[31mRegressed:\033[0m\n") != NULL && strstr(out, "\033[31mred") == NULL);
  json_free(r);
  json_free(a);
  json_free(b);

  /* Any value is safe to print. */
  EXPECT(strstr(print(NULL, 0), "0 regressed") != NULL);
  r = parse("{'hosts': [1, {'change': 'regressed', 'details': [1, {'text': 2}, {'kind': 'x', 'text': 'y'}]}, {'change': 'added', 'host': [], 'port': 'x'}]}");
  EXPECT(strstr(print(r, 0), "1 regressed, 1 added") != NULL);
  json_free(r);
}

static void check_load(int line, const char *text, const char *want) {
  const char *path = "tests/test_baseline.tmp";
  char err[200] = "";
  FILE *f = fopen(path, "wb");
  if (f == NULL)
    exit(1);
  for (const char *p = text; *p; p++)
    fputc(*p == '\'' ? '"' : *p, f);
  fclose(f);
  struct json *doc = baseline_load(path, err, sizeof(err));
  if ((doc != NULL) != (want == NULL) || (want && strstr(err, want) == NULL)) {
    printf("test_baseline.c:%d: FAILED: %s: %s\n", line, text, err);
    failures++;
  }
  json_free(doc);
  remove(path);
}
#define LOAD(text, want) check_load(__LINE__, text, want)

static void test_load(void) {
  char err[200] = "";
  EXPECT(baseline_load("tests/no such file", err, sizeof(err)) == NULL && strstr(err, "could not be opened") != NULL);
  LOAD("{'format': 1, 'results': []}", NULL);
  LOAD("{'format': 1, 'results': [{'host': 'a', 'port': 1}]}", NULL);
  LOAD("", "unexpected end");
  LOAD("{'format': 1, 'results': [", "at byte");
  LOAD("[]", "format 1");
  LOAD("7", "format 1");
  LOAD("{'results': []}", "format 1");
  LOAD("{'format': 2, 'results': []}", "format 1");
  LOAD("{'format': '1', 'results': []}", "format 1");
  LOAD("{'format': 1}", "no results array");
  LOAD("{'format': 1, 'results': {}}", "no results array");
  LOAD("{'format': 1, 'results': null}", "no results array");
  LOAD("{'format': 1, 'results': [{'host': 'a', 'port': 1}, 7]}", "result 2");
  LOAD("{'format': 1, 'results': [{'host': 1, 'port': 1}]}", "result 1");
  LOAD("{'format': 1, 'results': [{'host': 'a', 'port': '1'}]}", "result 1");
}

/* ---- A real document, damaged ---- */

static char *read_sample(size_t *len) {
  FILE *f = fopen(SAMPLE, "rb");
  char *text = malloc(1 << 20);
  if (f == NULL || text == NULL) {
    printf("Could not read " SAMPLE ".\n");
    exit(1);
  }
  *len = fread(text, 1, (1 << 20) - 1, f);
  text[*len] = '\0';
  fclose(f);
  return text;
}

/* Runs everything on a document, both as the earlier scan and as this one.  Returns the number of regressions as this one. */
static long run_both(const struct json *sample, const struct json *damaged, FILE *sink) {
  const struct json *good = json_member(sample, "results"), *bad = json_member(damaged, "results");
  struct json *r = baseline_compare(bad, good);
  baseline_print(sink, r, 1);
  json_free(r);
  r = baseline_compare(good, bad);
  baseline_print(sink, r, 0);
  long n = num(r, "regressions");
  json_free(r);
  r = summary_build(bad);
  summary_print(sink, r, 0);
  json_free(r);
  return n;
}

/* The end of the JSON value at p. */
static const char *value_end(const char *p) {
  int depth = 0, quoted = 0;
  for (;; p++) {
    if (quoted) {
      if (*p == '\\')
        p++;
      else if (*p == '"')
        quoted = 0;
      else
        continue;
    } else if (*p == '"')
      quoted = 1;
    else if (*p == '{' || *p == '[')
      depth++;
    else if (*p == '}' || *p == ']')
      depth--;
    if (quoted)
      continue;
    if (depth < 0)
      return p;
    if (depth == 0 && strchr(",}]\n", p[1]) != NULL)
      return p + 1;
  }
}

static void test_damaged(void) {
  static const char *const values[] = {"null", "-1", "\"x\"", "[{\"id\": 1}]", "true"};
  size_t len;
  char err[200], *text = read_sample(&len), *copy = malloc(len + 64);
  struct json *sample = baseline_load(SAMPLE, err, sizeof(err));
  FILE *sink = tmpfile();
  unsigned long seed = 1, parsed = 0, replaced = 0;

  EXPECT(sample != NULL && copy != NULL && sink != NULL);
  if (sample == NULL || copy == NULL || sink == NULL)
    exit(1);
  EXPECT(run_both(sample, sample, sink) == 0);
  {
    struct json *r = baseline_compare(json_member(sample, "results"), json_member(sample, "results"));
    EXPECT(num(r, "unchanged") == 5 && num(r, "regressions") == 0 && num(r, "improvements") == 0);
    json_free(r);
  }

  /* Every value in turn gets the wrong type. */
  const char *results = strstr(text, "\"results\"");
  for (const char *p = strchr(results, '['); (p = strpbrk(p, ":[,")) != NULL && *p; p++) {
    const char *start = p + 1 + strspn(p + 1, " \n"), *end;
    if (p[1] != ' ' && p[1] != '\n')
      continue; /* Inside a string. */
    for (end = start; *end && *end != '"' && strchr("tfn{[-0123456789", *end) == NULL; end++)
      ;
    if (end != start || *start == '\0')
      continue;
    end = value_end(start);
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
      size_t head = (size_t)(start - text), tail = len - (size_t)(end - text), n = strlen(values[i]);
      memcpy(copy, text, head);
      memcpy(copy + head, values[i], n);
      memcpy(copy + head + n, end, tail);
      struct json *damaged = json_parse(copy, head + n + tail, err, sizeof(err));
      if (damaged == NULL)
        continue; /* The comma was in a string, or this was a member's name. */
      replaced++;
      long regressions = run_both(sample, damaged, sink);
      /* Losing a verdict must never pass. */
      if (head > 11 && memcmp(start - 11, "\"verdict\": ", 11) == 0)
        EXPECT(regressions == 1);
      json_free(damaged);
      if (ftell(sink) > 1 << 24 && fseek(sink, 0, SEEK_SET) != 0)
        exit(1);
    }
  }
  EXPECT(replaced > 1000);

  /* Random bytes change. */
  for (int round = 0; round < 1500; round++) {
    memcpy(copy, text, len);
    for (int i = 0; i <= round % 3; i++) {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      size_t at = (seed >> 8) % len;
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      copy[at] = "0123456789abcdefnstTx\",:{}[]- "[(seed >> 16) % 30];
    }
    struct json *damaged = json_parse(copy, len, err, sizeof(err));
    if (damaged == NULL)
      continue;
    parsed++;
    run_both(sample, damaged, sink);
    json_free(damaged);
    if (ftell(sink) > 1 << 24 && fseek(sink, 0, SEEK_SET) != 0)
      exit(1);
  }
  EXPECT(parsed > 200);

  /* Values that aren't an array of results at all. */
  struct json *odd = parse("[1, 'x', null, true, [], {}, {'host': 1}, {'pqc': 1}, {'ssh': []}, {'ike': 'x'}, {'protocols': 3}]");
  for (const struct json *v = json_first(odd); v; v = json_next(v))
    json_free(baseline_compare(v, v));
  json_free(baseline_compare(odd, odd));
  json_free(baseline_compare(odd, json_member(sample, "results")));
  struct json *r = baseline_compare(NULL, NULL);
  EXPECT(num(r, "unchanged") == 0 && json_is_empty(json_member(r, "hosts")));
  json_free(r);
  json_free(odd);
  fclose(sink);
  json_free(sample);
  free(copy);
  free(text);
}

static struct json *many(int n, int step, const char *verdict) {
  struct json *list = json_new_array();
  for (int i = 0; i < n; i++) {
    struct json *h = json_add_object(list, NULL);
    json_add_format(h, "host", "host-%d.example", (int)((long long)i * step % n));
    json_add_int(h, "port", 443);
    json_add_bool(h, "connected", 1);
    struct json *pqc = json_add_object(h, "pqc");
    json_add_string(pqc, "verdict", verdict);
    struct json *f = json_add_item(pqc, "findings");
    json_add_string(f, "id", "pq-key-exchange");
    json_add_string(f, "severity", "pass");
    json_add_string(f, "text", "ok");
  }
  return list;
}

/* Text with many different findings or groups must not make it slow either. */
static struct json *crowded(int n) {
  struct json *list = json_new_array(), *h = json_add_object(list, NULL);
  json_add_string(h, "host", "a");
  json_add_int(h, "port", 1);
  json_add_bool(h, "connected", 1);
  struct json *pqc = json_add_object(h, "pqc"), *findings = json_add_array(pqc, "findings"), *groups = json_add_array(pqc, "groups");
  json_add_string(pqc, "verdict", "post-quantum");
  for (int i = 0; i < n; i++) {
    struct json *f = json_add_object(findings, NULL);
    json_add_format(f, "id", "id-%d", i / 2);
    json_add_string(f, "severity", "info");
    json_add_format(json_add_object(groups, NULL), "name", "group-%d", i);
  }
  return list;
}

static void test_size(void) {
  const int n = 20000;
  struct json *b = many(n, 1, "key-exchange-ready"), *a = many(n, 7, "key-exchange-ready"), *worse = many(n, 7, "not-ready");
  clock_t start = clock();
  struct json *r = baseline_compare(b, a);
  EXPECT(num(r, "unchanged") == n && num(r, "regressions") == 0);
  json_free(r);
  r = baseline_compare(b, worse);
  EXPECT(num(r, "regressions") == n);
  json_free(r);
  struct json *big = crowded(n);
  r = baseline_compare(big, json_first(NULL));
  json_free(r);
  struct json *one = crowded(1);
  json_free(baseline_compare(big, one));
  json_free(one);
  json_free(big);
  double seconds = (double)(clock() - start) / CLOCKS_PER_SEC;
  if (seconds > 10) {
    printf("test_baseline.c: FAILED: %d hosts took %.1f s\n", n, seconds);
    failures++;
  }
  json_free(b);
  json_free(a);
  json_free(worse);
}

/* A warning about how post-quantum key exchange is used only counts against a server that already had it. */
static void test_first_pq(void) {
#define PREFERENCE F("pq-preference", "warn", "picks x25519")
  CHECK(PQC("not-ready", FINDINGS(F("pq-key-exchange", "fail", "none"))),
        PQC("key-exchange-ready", FINDINGS(F("pq-key-exchange", "pass", "ok") ", " PREFERENCE)), "improved",
        "changed: pq-preference (warn) applies now");
  CHECK(PQC("key-exchange-ready", FINDINGS(F("pq-key-exchange", "pass", "ok"))),
        PQC("key-exchange-ready", FINDINGS(F("pq-key-exchange", "pass", "ok") ", " PREFERENCE)), "regressed",
        "regressed: New warn finding pq-preference");
}

int main(void) {
  test_first_pq();
  test_verdicts();
  test_findings();
  test_noise();
  test_algorithms();
  test_proofs();
  test_guidance();
  test_options();
  test_normal();
  test_matching();
  test_duplicates();
  test_print();
  test_load();
  test_damaged();
  test_size();
  if (failures == 0)
    printf("test_baseline: all tests passed\n");
  return failures != 0;
}
