/*
 * Unit tests for the configuration snippets in fixes.c.  Run with `make check`, from the top directory.
 * With the argument "apply" it reads one host as JSON from stdin instead, and writes it back with its fixes;
 * tests/test_fixes_config.py uses that to try the snippets on real servers.
 */
#include "../fixes.h"

#include <stdlib.h>
#include <string.h>

#include "../json.h"
#include "../pqc.h"

static int failures;

#define EXPECT(cond) do { if (!(cond)) { printf("test_fixes.c:%d: FAILED: %s\n", __LINE__, #cond); failures++; } } while (0)

#define F(id, severity) "{\"id\": \"" id "\", \"severity\": \"" severity "\"}"
#define G(name, kind) "{\"name\": \"" name "\", \"kind\": \"" kind "\"}"
#define PQC(more, findings) "{\"port\": 443, \"pqc\": {" more " \"findings\": [" findings "]}}"
#define SERVER(text) "\"server\": \"" text "\","
#define GROUPS(list) "\"groups\": [" list "],"
#define SSH(banner, kex, keys, findings) \
  "{\"port\": 22, \"ssh\": {\"banner\": \"" banner "\", \"key_exchange\": [" kex "], \"host_keys\": [" keys "], \"findings\": [" findings "]}}"
#define CLASSICAL G("x25519", "classical") "," G("secp256r1", "classical") "," G("secp384r1", "classical")
#define OPENSSH10 "SSH-2.0-OpenSSH_10.5"

static struct json *parse(const char *text) {
  char err[128];
  struct json *host = json_parse(text, strlen(text), err, sizeof(err));
  if (host == NULL) {
    printf("test_fixes.c: bad test input: %s\n  %s\n", err, text);
    exit(1);
  }
  return host;
}

static struct json *fixed(const char *text) {
  struct json *host = parse(text);
  fixes_add(host);
  return host;
}

static int count(const struct json *host) {
  int n = 0;
  for (const struct json *f = json_first(json_member(host, "fixes")); f; f = json_next(f))
    n++;
  return n;
}

static const struct json *fix_for(const struct json *host, const char *software) {
  for (const struct json *f = json_first(json_member(host, "fixes")); f; f = json_next(f))
    if (strcmp(json_string(json_member(f, "software")), software) == 0)
      return f;
  return NULL;
}

/* A member of the fix for this software, or "" so that it can be compared. */
static const char *field(const struct json *host, const char *software, const char *key) {
  const char *text = json_string(json_member(fix_for(host, software), key));
  return text ? text : "";
}

/* The ids a fix is for, in one string. */
static const char *ids(const struct json *host, const char *software) {
  static char out[512];
  out[0] = '\0';
  for (const struct json *id = json_first(json_member(fix_for(host, software), "findings")); id; id = json_next(id)) {
    strcat(out, out[0] ? " " : "");
    strcat(out, json_string(id));
  }
  return out;
}

static char *printed(const struct json *host, int colour) {
  static char out[16384];
  FILE *f = tmpfile();
  if (f == NULL)
    exit(1);
  fixes_print(f, host, colour);
  if (fseek(f, 0, SEEK_SET) != 0)
    exit(1);
  out[fread(out, 1, sizeof(out) - 1, f)] = '\0';
  fclose(f);
  return out;
}

static char *written(const struct json *host) {
  static char out[16384];
  FILE *f = tmpfile();
  if (f == NULL)
    exit(1);
  json_write(f, host, 0);
  if (fseek(f, 0, SEEK_SET) != 0)
    exit(1);
  out[fread(out, 1, sizeof(out) - 1, f)] = '\0';
  fclose(f);
  return out;
}

static void check_config(int line, const char *text, const char *software, const char *want_ids, const char *want) {
  struct json *host = fixed(text);
  if (strcmp(field(host, software, "config"), want) != 0 || strcmp(ids(host, software), want_ids) != 0) {
    printf("test_fixes.c:%d: FAILED\n  got  [%s]\n%s\n  want [%s]\n%s\n", line, ids(host, software), field(host, software, "config"), want_ids, want);
    failures++;
  }
  json_free(host);
}
#define CONFIG(text, software, want_ids, want) check_config(__LINE__, text, software, want_ids, want)

static void check_none(int line, const char *text) {
  struct json *host = fixed(text);
  if (json_member(host, "fixes") != NULL) {
    printf("test_fixes.c:%d: FAILED, not expected:\n%s\n", line, written(host));
    failures++;
  }
  if (printed(host, 1)[0] != '\0') {
    printf("test_fixes.c:%d: FAILED: printed something\n", line);
    failures++;
  }
  json_free(host);
}
#define NONE(text) check_none(__LINE__, text)

#define CIPHERS "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"
#define NOTE "# Clients that only have CBC ciphers, or RSA or DHE key exchange, can't connect after this.\n"

static void test_tls_mappings(void) {
  static const struct { const char *id, *config; } rules[] = {
    {"tls13", "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n"},
    {"legacy-protocols", "ssl_protocols TLSv1.2 TLSv1.3;\n"},
    {"broken-ciphers", NOTE "ssl_ciphers " CIPHERS ";\n"},
    {"obsolete-key-exchange", NOTE "ssl_ciphers " CIPHERS ";\n"},
    {"pq-key-exchange", "ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n"},
    {"pq-preference", "ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n"},
    {"hrr-upgrade", "ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n"},
    {"obsolete-kyber", "ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n"},
    {"tls12-p384", "ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n"},
  };
  char text[512];
  for (size_t i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
    snprintf(text, sizeof(text), PQC(SERVER("nginx"), F("%s", "fail")), rules[i].id);
    check_config(__LINE__, text, "nginx", rules[i].id, rules[i].config);
    snprintf(text, sizeof(text), PQC(SERVER("nginx"), F("%s", "pass")), rules[i].id);
    check_none(__LINE__, text);
  }
  /* The milder variant means that the certificate or the version is the problem. */
  NONE(PQC("", F("pq-key-exchange", "warn")));

  CONFIG(PQC(SERVER("Apache"), F("tls13", "fail") "," F("broken-ciphers", "fail")), "Apache httpd", "tls13 broken-ciphers",
         "SSLProtocol -all +TLSv1.2 +TLSv1.3\n" NOTE "SSLCipherSuite " CIPHERS "\nSSLOpenSSLConfCmd Groups X25519MLKEM768/P-384:X25519:P-256\n");
  CONFIG(PQC("", F("tls13", "fail") "," F("broken-ciphers", "fail")), "HAProxy", "tls13 broken-ciphers",
         "global\n    ssl-default-bind-options ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.3\n    " NOTE "    ssl-default-bind-ciphers " CIPHERS
         "\n    ssl-default-bind-curves X25519MLKEM768/P-384:X25519:P-256\n");
  CONFIG(PQC("", F("legacy-protocols", "fail")), "HAProxy", "legacy-protocols", "global\n    ssl-default-bind-options ssl-min-ver TLSv1.2\n");
}

/* Findings that no setting fixes, or that need a decision about which clients to lose. */
static void test_no_fix(void) {
  static const char *const tls[] = {"certificate-lifetime", "hybrid-share-validation", "policy-deadline", "browser-offer-fails", "certificate", "chain-invalid",
                                    "classical-fallback", "cnsa2-only", "extended-master-secret", "incomplete", "leaf-key", "mixed-addresses", "nist-unapproved",
                                    "nothing-negotiated", "old-openssl", "p256-ca", "p256-ca-alternate", "platform", "pq-auth-only", "pq-authentication",
                                    "pq-group-unproven", "tls12", "weak-certificate", "weak-groups", "quic-pq-key-exchange"};
  static const char *const ssh[] = {"ssh-classical-fallback", "ssh-pq-host-key", "ssh-pq-host-key-unproven", "ssh-software", "ssh-pq-kex-unproven"};
  static const char *const ike[] = {"ike-no-proposal", "ike-pq-kex-unproven"};
  char text[512];
  for (size_t i = 0; i < sizeof(tls) / sizeof(tls[0]); i++) {
    EXPECT(pqc_finding_id_known(tls[i]));
    snprintf(text, sizeof(text), PQC(SERVER("nginx"), F("%s", "fail")), tls[i]);
    check_none(__LINE__, text);
  }
  for (size_t i = 0; i < sizeof(ssh) / sizeof(ssh[0]); i++) {
    EXPECT(pqc_finding_id_known(ssh[i]));
    snprintf(text, sizeof(text), SSH(OPENSSH10, G("curve25519-sha256", "classical"), G("ssh-ed25519", "classical"), F("%s", "fail")), ssh[i]);
    check_none(__LINE__, text);
  }
  for (size_t i = 0; i < sizeof(ike) / sizeof(ike[0]); i++) {
    EXPECT(pqc_finding_id_known(ike[i]));
    snprintf(text, sizeof(text), "{\"ike\": {\"findings\": [" F("%s", "fail") "]}}", ike[i]);
    check_none(__LINE__, text);
  }
}

static void test_keeps_what_is_good(void) {
  /* Several findings give one snippet, and no directive twice. */
  CONFIG(PQC(SERVER("nginx/1.28.0") GROUPS(CLASSICAL), F("legacy-protocols", "fail") "," F("obsolete-key-exchange", "warn") "," F("broken-ciphers", "fail") "," F("pq-key-exchange", "fail")),
         "nginx", "legacy-protocols broken-ciphers obsolete-key-exchange pq-key-exchange",
         "ssl_protocols TLSv1.2 TLSv1.3;\n" NOTE "ssl_ciphers " CIPHERS ";\nssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n");
  /* A group that the operator turned off doesn't come back. */
  CONFIG(PQC(SERVER("nginx") GROUPS(G("secp384r1", "classical")), F("pq-key-exchange", "fail")), "nginx", "pq-key-exchange", "ssl_ecdh_curve X25519MLKEM768/P-384;\n");
  CONFIG(PQC(SERVER("nginx") GROUPS(G("x25519", "classical") "," G("secp256r1", "classical")), F("pq-key-exchange", "fail")), "nginx", "pq-key-exchange",
         "ssl_ecdh_curve X25519MLKEM768/X25519:P-256;\n");
  CONFIG(PQC(SERVER("nginx") GROUPS(G("x25519", "classical") "," G("secp521r1", "classical")), F("tls12-p384", "warn")), "nginx", "tls12-p384",
         "ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-521;\n");
  /* Nor does a better post-quantum group go away, and a post-quantum only server stays that. */
  CONFIG(PQC(SERVER("nginx") GROUPS(G("X25519MLKEM768", "hybrid") "," G("SecP256r1MLKEM768", "hybrid") "," G("SecP384r1MLKEM1024", "hybrid") "," G("MLKEM1024", "pure") "," CLASSICAL), F("pq-preference", "warn")),
         "nginx", "pq-preference", "ssl_ecdh_curve MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768/P-384:X25519:P-256;\n");
  CONFIG(PQC(SERVER("nginx") GROUPS(G("SecP384r1MLKEM1024", "hybrid")), F("pq-key-exchange", "fail")), "nginx", "pq-key-exchange",
         "ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768;\n");
  /* But not if the list may have gaps: a group could be in use that didn't answer. */
  CONFIG(PQC(SERVER("nginx") GROUPS(G("SecP384r1MLKEM1024", "hybrid")), F("incomplete", "warn") "," F("pq-key-exchange", "fail")), "nginx", "pq-key-exchange",
         "ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768/P-384:X25519:P-256;\n");
  /* TLSv1.2 needs the curve of the certificate in the list. */
  CONFIG(PQC(SERVER("nginx") "\"chains\": [{\"certificates\": [{\"key\": \"EC P-521\"}]}],", F("tls13", "fail")), "nginx", "tls13",
         "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256:P-521;\n");
  /* Only classical groups that are left out: give clients the usual ones. */
  CONFIG(PQC(SERVER("nginx") GROUPS(G("MLKEM768", "pure") "," G("ffdhe2048", "classical")), F("pq-key-exchange", "fail")), "nginx", "pq-key-exchange",
         "ssl_ecdh_curve X25519MLKEM768:MLKEM768/P-384:X25519:P-256;\n");
  /* Draft Kyber goes, and what the server claims but can't do isn't taken over. */
  CONFIG(PQC(SERVER("nginx") GROUPS(G("X25519Kyber768Draft00", "obsolete") "," G("MLKEM768", "unproven") "," G("x25519", "classical")), F("obsolete-kyber", "fail")), "nginx", "obsolete-kyber",
         "ssl_ecdh_curve X25519MLKEM768/X25519;\n");

  /* TLSv1.2 isn't turned on where it is off. */
  CONFIG("{\"protocols\": {\"TLSv1.0\": true, \"TLSv1.2\": false, \"TLSv1.3\": true}, \"pqc\": {" SERVER("nginx") "\"findings\": [" F("legacy-protocols", "fail") "]}}", "nginx", "legacy-protocols",
         "ssl_protocols TLSv1.3;\n");
  CONFIG("{\"protocols\": {\"TLSv1.0\": true, \"TLSv1.2\": false, \"TLSv1.3\": false}, \"pqc\": {" SERVER("nginx") "\"findings\": [" F("legacy-protocols", "fail") "]}}", "nginx", "legacy-protocols",
         "ssl_protocols TLSv1.2 TLSv1.3;\n");

  /* Post-quantum groups that fail need another repair than a group list. */
  NONE(PQC("", F("pq-group-unproven", "fail") "," F("pq-key-exchange", "fail")));
  NONE(PQC("", F("browser-offer-fails", "fail") "," F("pq-key-exchange", "fail")));
  CONFIG(PQC(SERVER("nginx"), F("pq-group-unproven", "fail") "," F("pq-key-exchange", "fail") "," F("legacy-protocols", "fail")), "nginx", "legacy-protocols", "ssl_protocols TLSv1.2 TLSv1.3;\n");
}

static void test_detection(void) {
  static const struct { const char *server; int n; const char *software; } headers[] = {
    {"nginx", 1, "nginx"}, {"nginx/1.18.0 (Ubuntu)", 1, "nginx"}, {"openresty/1.27.1.2", 1, "nginx"}, {"openresty", 1, "nginx"},
    {"Apache", 1, "Apache httpd"}, {"Apache/2.4.58 (Ubuntu) OpenSSL/3.0.13", 1, "Apache httpd"}, {"Apache (Debian)", 1, "Apache httpd"},
    {"Apache-Coyote/1.1", 3, "HAProxy"}, {"Apache Tomcat", 3, "HAProxy"}, {"nginxed", 3, "HAProxy"}, {"gunicorn", 3, "HAProxy"}, {"", 3, "HAProxy"},
    {"Microsoft-IIS/10.0", 0, NULL}, {"Caddy", 0, NULL}, {"istio-envoy", 0, NULL}, {"awselb/2.0", 0, NULL}, {"cloudflare", 0, NULL},
  };
  char text[512];
  for (size_t i = 0; i < sizeof(headers) / sizeof(headers[0]); i++) {
    snprintf(text, sizeof(text), PQC(SERVER("%s"), F("pq-key-exchange", "fail")), headers[i].server);
    struct json *host = fixed(text);
    if (count(host) != headers[i].n || (headers[i].software && fix_for(host, headers[i].software) == NULL)) {
      printf("test_fixes.c: FAILED: %d fixes for '%s'\n", count(host), headers[i].server);
      failures++;
    }
    json_free(host);
  }
  /* No HTTP on this port, unless a Server header says so. */
  NONE("{\"port\": 25, \"pqc\": {\"server\": null, \"findings\": [" F("pq-key-exchange", "fail") "]}}");
  CONFIG("{\"port\": 993, \"pqc\": {" SERVER("nginx") "\"findings\": [" F("legacy-protocols", "fail") "]}}", "nginx", "legacy-protocols", "ssl_protocols TLSv1.2 TLSv1.3;\n");
}

static void test_requirements(void) {
  struct json *host = fixed(PQC(SERVER("Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips"), F("legacy-protocols", "fail") "," F("pq-key-exchange", "fail") "," F("old-openssl", "info")));
  EXPECT(strcmp(field(host, "Apache httpd", "requires"), "Apache httpd 2.4.36 or later, with OpenSSL 3.5 or later. The Server header shows an older httpd: upgrade that first."
                " The Server header shows an older OpenSSL: upgrade that first. Until then, leave out the line with X25519MLKEM768.") == 0);
  EXPECT(strcmp(field(host, "Apache httpd", "check"), "apachectl configtest") == 0);
  json_free(host);

  host = fixed(PQC(SERVER("Apache/2.4.66 (Unix) OpenSSL/3.5.4"), F("pq-key-exchange", "fail")));
  EXPECT(strcmp(field(host, "Apache httpd", "requires"), "Apache httpd 2.4.36 or later, with OpenSSL 3.5 or later.") == 0);
  json_free(host);

  host = fixed(PQC(SERVER("Apache/2.4.66 OpenSSL/1.1.1k"), F("legacy-protocols", "fail")));
  EXPECT(strcmp(field(host, "Apache httpd", "requires"), "Apache httpd 2.4.36 or later, with OpenSSL 1.1.1 or later.") == 0);
  json_free(host);

  host = fixed(PQC(SERVER("Apache/2.4.66 OpenSSL/1.0.2k"), F("legacy-protocols", "fail")));
  EXPECT(strstr(field(host, "Apache httpd", "requires"), "older OpenSSL") != NULL);
  json_free(host);

  host = fixed(PQC(SERVER("nginx/1.12.2"), F("legacy-protocols", "fail")));
  EXPECT(strstr(field(host, "nginx", "requires"), "older nginx") != NULL);
  json_free(host);

  host = fixed(PQC(SERVER("nginx/99999999999999999999.1"), F("broken-ciphers", "fail")));
  EXPECT(count(host) == 1 && json_member(fix_for(host, "nginx"), "requires") != NULL && field(host, "nginx", "requires")[0] == '\0');
  json_free(host);
}

static void test_platform_and_origin(void) {
  NONE(PQC("\"platform\": \"Cloudflare\"," SERVER("nginx"), F("pq-key-exchange", "fail") "," F("legacy-protocols", "fail")));

  /* The origin behind a CDN can be fixed, but the header says nothing about it. */
  struct json *host = fixed(PQC("\"platform\": \"Fastly\", \"origin\": {\"ip\": \"192.0.2.1\", \"answered\": true, \"group\": \"x25519\"}," SERVER("Apache/2.2"),
                                F("legacy-protocols", "fail") "," F("origin-pq-key-exchange", "fail")));
  EXPECT(count(host) == 3);
  EXPECT(strcmp(ids(host, "nginx"), "origin-pq-key-exchange") == 0);
  EXPECT(strcmp(field(host, "nginx", "config"), "ssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n") == 0);
  EXPECT(strstr(field(host, "nginx", "file"), "origin") && strstr(field(host, "Apache httpd", "file"), "origin") && strstr(field(host, "HAProxy", "file"), "origin"));
  EXPECT(strstr(field(host, "Apache httpd", "requires"), "older") == NULL);
  json_free(host);

  CONFIG(PQC("\"platform\": \"Fastly\", \"origin\": {\"group\": null},", F("origin-pq-key-exchange", "fail")), "nginx", "origin-pq-key-exchange",
         "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768/P-384:X25519:P-256;\n");
  NONE(PQC("\"platform\": \"Fastly\",", F("origin-pq-key-exchange", "info"))); /* It didn't answer. */
}

#define CURVE G("curve25519-sha256", "classical")
#define SNTRUP G("sntrup761x25519-sha512@openssh.com", "sntrup")
#define MLKEM G("mlkem768x25519-sha256", "mlkem")
#define SHA1 G("diffie-hellman-group14-sha1", "weak")
#define ED25519 G("ssh-ed25519", "classical")
#define RSA_SHA1 G("ssh-rsa", "weak")

static void test_ssh(void) {
  CONFIG(SSH(OPENSSH10, SNTRUP "," CURVE "," G("ecdh-sha2-nistp384", "classical") "," SHA1, ED25519, F("ssh-pq-key-exchange", "warn") "," F("ssh-weak-key-exchange", "warn")), "OpenSSH",
         "ssh-pq-key-exchange ssh-weak-key-exchange", "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp384\n");
  CONFIG(SSH(OPENSSH10, MLKEM "," CURVE "," SHA1, RSA_SHA1 "," G("rsa-sha2-512", "classical") "," ED25519, F("ssh-weak-key-exchange", "warn") "," F("ssh-weak-host-key", "warn")), "OpenSSH",
         "ssh-weak-key-exchange ssh-weak-host-key", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nHostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n");
  /* ML-KEM isn't added to a list for another finding. */
  CONFIG(SSH(OPENSSH10, CURVE "," SHA1, ED25519, F("ssh-weak-key-exchange", "warn")), "OpenSSH", "ssh-weak-key-exchange", "KexAlgorithms curve25519-sha256\n");
  /* Removing the weak methods must leave a classical one. */
  CONFIG(SSH(OPENSSH10, MLKEM "," SHA1, ED25519, F("ssh-weak-key-exchange", "warn")), "OpenSSH", "ssh-weak-key-exchange", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n");
  CONFIG(SSH(OPENSSH10, SHA1, ED25519, F("ssh-weak-key-exchange", "warn")), "OpenSSH", "ssh-weak-key-exchange", "KexAlgorithms curve25519-sha256\n");
  /* Offered, but it doesn't work. */
  NONE(SSH(OPENSSH10, MLKEM "," CURVE, ED25519, F("ssh-pq-kex-unproven", "fail") "," F("ssh-pq-key-exchange", "fail")));
  /* Controlled by GSSAPIKexAlgorithms. */
  NONE(SSH(OPENSSH10, MLKEM "," G("gss-group14-sha1-toWM5Slw5Ew8Mqkay+al2g==", "weak"), ED25519, F("ssh-weak-key-exchange", "warn")));
  /* The same RSA key with SHA-2; a DSA key can't be used in another way. */
  CONFIG(SSH("SSH-2.0-OpenSSH_7.1", MLKEM, RSA_SHA1, F("ssh-weak-host-key", "warn")), "OpenSSH", "ssh-weak-host-key", "HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256\n");
  NONE(SSH("SSH-2.0-OpenSSH_6.6", CURVE, G("ssh-dss", "weak"), F("ssh-weak-host-key", "warn")));

  /* Only OpenSSH, and not its Windows build. */
#define NO_PQ F("ssh-pq-key-exchange", "fail")
  NONE(SSH("SSH-2.0-dropbear_2022.83", CURVE, ED25519, NO_PQ));
  NONE(SSH("SSH-2.0-Evil OpenSSH_9.9", CURVE, ED25519, NO_PQ));
  NONE(SSH("SSH-2.0-OpenSSH_for_Windows_9.5", CURVE, ED25519, NO_PQ));
  NONE(SSH("SSH-2.0-OpenSSH_", CURVE, ED25519, NO_PQ));
  NONE(SSH("", CURVE, ED25519, NO_PQ));
  NONE(SSH(OPENSSH10, "", ED25519, NO_PQ)); /* Nothing is known about what to keep. */

  struct json *host = fixed(SSH("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", CURVE, ED25519, NO_PQ "," F("ssh-software", "info")));
  EXPECT(strcmp(ids(host, "OpenSSH"), "ssh-pq-key-exchange ssh-software") == 0);
  EXPECT(strstr(field(host, "OpenSSH", "requires"), "upgrade first") != NULL);
  json_free(host);
  host = fixed(SSH("SSH-2.0-OpenSSH_9.9", CURVE, ED25519, NO_PQ));
  EXPECT(strcmp(field(host, "OpenSSH", "requires"), "OpenSSH 9.9 or later.") == 0);
  json_free(host);
}

static void test_ike(void) {
#define IKE(findings) "{\"port\": 500, \"ike\": {\"findings\": [" findings "]}}"
  struct json *host = fixed(IKE(F("ike-pq-key-exchange", "fail")));
  EXPECT(count(host) == 1 && strstr(field(host, "strongSwan", "config"), "\nproposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768,default\n"));
  json_free(host);
  NONE(IKE(F("ike-pq-key-exchange", "warn")));
  NONE(IKE(F("ike-pq-kex-unproven", "fail") "," F("ike-pq-key-exchange", "fail")));
}

/* Nothing a server sends may reach a snippet or a command. */
static void test_hostile(void) {
#define EVIL "\\u001b[31mEVIL; rm -rf / $(x) `y`\\n\\\" <script>"
  static const char *const hosts[] = {
    PQC(SERVER("nginx/1.2 " EVIL " OpenSSL/" EVIL) GROUPS(G(EVIL, "classical") "," G("X25519MLKEM768;" EVIL, "hybrid")), F("tls13", "fail") "," F("broken-ciphers", "fail") "," F(EVIL, "fail") "," F("pq-preference", EVIL)),
    PQC(SERVER("Apache/" EVIL), F("pq-key-exchange", "fail")),
    PQC(SERVER(EVIL), F("pq-key-exchange", "fail")),
    SSH("SSH-2.0-OpenSSH_7.4 " EVIL, G(EVIL, "classical") "," G("curve25519-sha256 " EVIL, "classical") "," G("curve25519-sha256", EVIL) "," SHA1, G(EVIL, "weak") "," RSA_SHA1,
        F("ssh-pq-key-exchange", "fail") "," F("ssh-weak-key-exchange", "warn") "," F("ssh-weak-host-key", "warn") "," F("ssh-software", "info")),
  };
  for (size_t i = 0; i < sizeof(hosts) / sizeof(hosts[0]); i++) {
    struct json *host = fixed(hosts[i]);
    EXPECT(count(host) > 0);
    struct json *only = json_new_object(); /* Just the fixes, without the input. */
    for (const struct json *f = json_first(json_member(host, "fixes")); f; f = json_next(f))
      for (const struct json *m = json_first(f); m; m = json_next(m))
        json_add_string(json_add_item(only, "all"), json_key(m), json_string(m));
    EXPECT(strstr(written(only), "EVIL") == NULL && strstr(written(only), "script") == NULL && strchr(written(only), 0x1b) == NULL);
    EXPECT(strstr(printed(host, 0), "EVIL") == NULL);
    json_free(only);
    json_free(host);
  }
  /* A server that repeats names doesn't make the list longer. */
  CONFIG(SSH(OPENSSH10, CURVE "," CURVE "," CURVE, ED25519, NO_PQ "," NO_PQ), "OpenSSH", "ssh-pq-key-exchange", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n");

  /* fixes_print() may get a report from a file. */
  struct json *host = parse("{\"fixes\": [1, null, {}, {\"software\": 5, \"config\": \"x\"}, {\"software\": \"a\\u001b[2J\", \"config\": \"one\\ntwo\\u001b[2J\\n\\nend\", \"findings\": [7, \"\\u009b\"], \"file\": [], \"check\": \"\\u202e\"}]}");
  EXPECT(strchr(printed(host, 0), 0x1b) == NULL);
  EXPECT(strstr(printed(host, 0), "\n    one\n    two\\u001b[2J\n    \n    end\n") != NULL);
  json_free(host);
}

static void test_odd_shapes(void) {
  static const char *const shapes[] = {
    "{}", "[]", "\"text\"", "{\"pqc\": null}", "{\"pqc\": []}", "{\"pqc\": {}}", "{\"pqc\": {\"findings\": {}}}", "{\"pqc\": {\"findings\": [null, 1, \"tls13\", [], {}]}}",
    "{\"pqc\": {\"findings\": [{\"id\": 5, \"severity\": \"fail\"}, {\"id\": \"tls13\"}, {\"id\": \"tls13\", \"severity\": 3}]}}", "{\"ssh\": 1}", "{\"ssh\": {\"banner\": []}}",
    "{\"ssh\": {\"banner\": \"SSH-2.0-OpenSSH_9.0\"}}", "{\"ssh\": {\"banner\": \"SSH-2.0-OpenSSH_9.0\", \"key_exchange\": 4, \"host_keys\": {}, \"findings\": [" NO_PQ "," F("ssh-weak-host-key", "warn") "]}}",
    "{\"ike\": \"x\"}", "{\"ike\": {\"findings\": 1}}", "{\"fixes\": null}", "{\"fixes\": 3}"};
  for (size_t i = 0; i < sizeof(shapes) / sizeof(shapes[0]); i++) {
    struct json *host = fixed(shapes[i]);
    EXPECT(count(host) == 0);
    EXPECT(printed(host, 0)[0] == '\0');
    json_free(host);
  }
  struct json *host = fixed("{\"port\": \"x\", \"protocols\": [], \"pqc\": {\"server\": 4, \"platform\": [], \"groups\": [1, {\"name\": 2}], \"origin\": 1, \"findings\": [" F("tls13", "fail") "," F("origin-pq-key-exchange", "fail") "]}}");
  EXPECT(count(host) == 6);
  json_free(host);
  fixes_add(NULL);
  EXPECT(printed(NULL, 0)[0] == '\0');
}

static void test_twice_and_print(void) {
  struct json *host = fixed(PQC("", F("tls13", "fail") "," F("broken-ciphers", "fail")));
  char *once = strdup(written(host));
  fixes_add(host);
  EXPECT(strcmp(once, written(host)) == 0 && count(host) == 3);
  free(once);

  /* Colours stay out of what is copied, and nothing in a snippet needs an escape that would change it. */
  EXPECT(strchr(printed(host, 1), 0x1b) != NULL && strchr(printed(host, 0), 0x1b) == NULL);
  int in_config = 0;
  for (char *line = strtok(printed(host, 1), "\n"); line; line = strtok(NULL, "\n"))
    if (strncmp(line, "    ", 4) == 0) {
      in_config++;
      EXPECT(strchr(line, 0x1b) == NULL && strchr(line, '\\') == NULL);
    }
  EXPECT(in_config == 4 + 4 + 5);
  for (const struct json *f = json_first(json_member(host, "fixes")); f; f = json_next(f)) {
    const char *config = json_string(json_member(f, "config"));
    EXPECT(config[strlen(config) - 1] == '\n' && strpbrk(config, "\"\\") == NULL);
    EXPECT(strncmp(json_string(json_member(f, "source")), "https://", 8) == 0);
  }
  json_free(host);
}

/* Every finding id that fixes.c names has to exist, or its snippet would never be shown. */
static void test_ids_known(void) {
  static const char *const before[] = {"finding(pqc, \"", "finding(ssh, \"", "finding(ike, \"", "add_id(&ids, \"", "add_id(&fix.ids, \"", "ids = {{\"", "  {\""};
  char line[1024];
  int n = 0;
  FILE *f = fopen("fixes.c", "r");
  if (f == NULL) {
    printf("test_fixes.c: FAILED: run this from the top directory\n");
    failures++;
    return;
  }
  while (fgets(line, sizeof(line), f))
    for (size_t i = 0; i < sizeof(before) / sizeof(before[0]); i++)
      for (const char *p = line; (p = strstr(p, before[i])) != NULL;) {
        char id[64];
        p += strlen(before[i]);
        if (i == 6 && p != line + 4)
          continue; /* Only the rows of tls_rules. */
        snprintf(id, sizeof(id), "%.*s", (int)strcspn(p, "\""), p);
        n++;
        if (!pqc_finding_id_known(id)) {
          printf("test_fixes.c: FAILED: unknown finding id '%s' in fixes.c\n", id);
          failures++;
        }
      }
  fclose(f);
  EXPECT(n >= 25);
}

static int apply(void) {
  char err[128];
  struct json *host = json_read(stdin, err, sizeof(err));
  if (host == NULL) {
    fprintf(stderr, "%s\n", err);
    return 1;
  }
  fixes_add(host);
  json_write(stdout, host, 0);
  json_free(host);
  return 0;
}

int main(int argc, char **argv) {
  if (argc > 1 && strcmp(argv[1], "apply") == 0)
    return apply();
  test_tls_mappings();
  test_no_fix();
  test_keeps_what_is_good();
  test_detection();
  test_requirements();
  test_platform_and_origin();
  test_ssh();
  test_ike();
  test_hostile();
  test_odd_shapes();
  test_twice_and_print();
  test_ids_known();
  printf(failures ? "%d fixes tests FAILED\n" : "All fixes tests passed\n", failures);
  return failures != 0;
}
