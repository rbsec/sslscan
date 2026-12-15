/*
 * Configuration to paste for what the findings report.  See fixes.h.
 *
 * Every byte of a snippet comes from a string in this file.  What a server
 * sends (its Server header, its SSH banner, the names it lists) only decides
 * which of them are used.
 *
 * A snippet replaces lists such as the key exchange groups, so it starts from
 * what the server already offers: the good part stays, and nothing that the
 * operator had turned off comes back.
 */
#include "fixes.h"

#include <stdlib.h>
#include <string.h>

#include "json.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

#define MAX_IDS 16
#define CONFIG_MAX 2048

enum { NEED_PROTOCOLS = 1, NEED_CIPHERS = 2, NEED_GROUPS = 4 };

/* Findings about TLS that a setting in the web server fixes.  The others need a new certificate, an update, or a
   decision about which clients may lose access (classical-fallback, weak-groups, nist-unapproved, tls12). */
static const struct tls_rule {
  const char *id;
  int needs;
  int fail_only; /* Less severe variants have another cause. */
} tls_rules[] = {
  {"tls13", NEED_PROTOCOLS | NEED_GROUPS, 0},
  {"legacy-protocols", NEED_PROTOCOLS, 0},
  {"broken-ciphers", NEED_CIPHERS, 0},
  {"obsolete-key-exchange", NEED_CIPHERS, 0},
  {"pq-key-exchange", NEED_GROUPS, 1},
  {"pq-preference", NEED_GROUPS, 0},
  {"hrr-upgrade", NEED_GROUPS, 0},
  {"obsolete-kyber", NEED_GROUPS, 0},
  {"tls12-p384", NEED_GROUPS, 0},
};

/* ECDHE with AES-GCM.  AES-256 comes first, so that a server with its own preference still meets CNSA 1.0. */
#define TLS12_CIPHERS "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"
#define CIPHERS_NOTE "# Clients that only have CBC ciphers, or RSA or DHE key exchange, can't connect after this.\n"

/* The groups of OpenSSL's list syntax: a server only looks past a '/' when the client supports nothing before it. */
#define DEFAULT_CLASSICAL "P-384:X25519:P-256"

enum { NGINX = 1, APACHE = 2, HAPROXY = 4, ALL_SERVERS = NGINX | APACHE | HAPROXY };

struct ids {
  const char *id[MAX_IDS];
  size_t n;
};

struct tls_fix {
  struct ids ids;
  int needs;
  int tls12;          /* Keep TLSv1.2. */
  int tls13_missing;
  int old_openssl;    /* The server shows an OpenSSL that can't do what the snippet needs. */
  char groups[256];
};

/* Text too long for the buffer would be a bug here: the tests check that each snippet is complete. */
static void append(char *out, size_t len, const char *text) {
  size_t used = strlen(out);
  if (used < len)
    snprintf(out + used, len - used, "%s", text);
}

static void append_item(char *list, size_t len, const char *separator, const char *item) {
  if (list[0])
    append(list, len, separator);
  append(list, len, item);
}

static void add_id(struct ids *ids, const char *id) {
  for (size_t i = 0; i < ids->n; i++)
    if (strcmp(ids->id[i], id) == 0)
      return;
  if (ids->n < MAX_IDS)
    ids->id[ids->n++] = id;
}

static int is(const char *a, const char *b) {
  return a != NULL && strcmp(a, b) == 0;
}

static int starts_with(const char *text, const char *prefix) {
  return text != NULL && strncmp(text, prefix, strlen(prefix)) == 0;
}

/* Returns the severity if there is something to fix, otherwise NULL. */
static const char *finding(const struct json *parent, const char *id) {
  for (const struct json *f = json_first(json_member(parent, "findings")); f != NULL; f = json_next(f)) {
    const char *severity = json_string(json_member(f, "severity"));
    if (is(json_string(json_member(f, "id")), id) && severity != NULL && strcmp(severity, "pass") != 0)
      return severity;
  }
  return NULL;
}

/* Whether a list of strings, or of objects with a name, holds 'name'.  Groups that don't work have the kind "unproven". */
static int offers(const struct json *list, const char *name) {
  for (const struct json *item = json_first(list); item != NULL; item = json_next(item)) {
    const char *text = json_string(item);
    if (is(text != NULL ? text : json_string(json_member(item, "name")), name) && !is(json_string(json_member(item, "kind")), "unproven"))
      return 1;
  }
  return 0;
}

/* Compares the "1.2.3" at 'text' with a version.  Returns 1 if it is older, 0 if not or if there is no number. */
static int older(const char *text, long major, long minor, long patch) {
  const long want[3] = {major, minor, patch};
  for (int i = 0; i < 3; i++) {
    if (*text < '0' || *text > '9')
      return i > 0 && want[i] > 0; /* "1.2" is 1.2.0. */
    char *end;
    long n = strtol(text, &end, 10); /* Saturates instead of overflowing. */
    if (n != want[i])
      return n < want[i];
    text = end + (*end == '.');
  }
  return 0;
}

/* Where the fixes go.  The array is only made for the first one, and replaces that of an earlier call. */
struct output {
  struct json *host;
  int started;
};

static void add_fix(struct output *out, const char *software, const struct ids *ids, const char *file, const char *config,
                    const char *requires, const char *check, const char *source) {
  struct json *fix, *list;
  if (!out->started)
    json_add_array(out->host, "fixes");
  out->started = 1;
  fix = json_add_item(out->host, "fixes");
  json_add_string(fix, "software", software);
  list = json_add_array(fix, "findings");
  for (size_t i = 0; i < ids->n; i++)
    json_add_string(list, NULL, ids->id[i]);
  json_add_string(fix, "file", file);
  json_add_string(fix, "config", config);
  json_add_string(fix, "requires", requires != NULL && requires[0] ? requires : NULL);
  json_add_string(fix, "check", check);
  json_add_string(fix, "source", source);
}

/* The software behind a Server header, or all that is common if the header doesn't tell. */
static int detect_server(const char *server) {
  /* These end TLS themselves and are configured in another way, or not by the operator at all. */
  static const char *const others[] = {"Microsoft-IIS", "Microsoft-HTTPAPI", "Microsoft-Azure-Application-Gateway", "Caddy", "envoy", "istio-envoy",
                                       "LiteSpeed", "awselb/", "AmazonS3", "CloudFront", "cloudflare", "AkamaiGHost", "BigIP", "gws", "Google Frontend"};
  static const struct { const char *name; int software; } known[] = {{"nginx", NGINX}, {"openresty", NGINX}, {"Apache", APACHE}};

  if (server == NULL)
    return ALL_SERVERS;
  for (size_t i = 0; i < COUNT(known); i++)
    if (starts_with(server, known[i].name)) {
      const char *rest = server + strlen(known[i].name);
      if (*rest == '\0' || *rest == '/' || strncmp(rest, " (", 2) == 0) /* Not "Apache-Coyote", which is Tomcat. */
        return known[i].software;
    }
  for (size_t i = 0; i < COUNT(others); i++)
    if (starts_with(server, others[i]))
      return 0;
  return ALL_SERVERS;
}

/* Ports where STARTTLS or TLS carries something other than HTTP, so the settings of a web server don't apply. */
static int is_other_protocol(long port) {
  static const long ports[] = {21, 25, 110, 119, 143, 389, 465, 563, 587, 636, 853, 989, 990, 992, 993, 994, 995, 1433, 2525, 3268, 3269, 3306, 3389,
                               4190, 5061, 5222, 5223, 5269, 5432, 5671, 6514, 6697, 8883, 9093, 27017};
  for (size_t i = 0; i < COUNT(ports); i++)
    if (port == ports[i])
      return 1;
  return 0;
}

/* Whether a certificate has a P-521 key.  OpenSSL only uses one with TLSv1.2 if the group list has its curve. */
static int has_p521_certificate(const struct json *pqc) {
  for (const struct json *chain = json_first(json_member(pqc, "chains")); chain != NULL; chain = json_next(chain))
    if (is(json_string(json_member(json_first(json_member(chain, "certificates")), "key")), "EC P-521"))
      return 1;
  return 0;
}

/* Builds the group list: X25519MLKEM768 and the other post-quantum groups the server has, then its classical ones. */
static void choose_groups(const struct json *pqc, char *out, size_t len) {
  /* The strongest go first.  Browsers still get X25519MLKEM768 at once: OpenSSL prefers a group with a key share. */
  static const char *const hybrid[] = {"MLKEM1024", "SecP384r1MLKEM1024", "X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768"};
  /* The names that sslscan prints, then those that OpenSSL takes.  The first three are the default. */
  static const char *const classical[][2] = {{"secp384r1", "P-384"}, {"x25519", "X25519"}, {"secp256r1", "P-256"}, {"secp521r1", "P-521"}};
  const struct json *groups = json_member(pqc, "groups");
  int any_pq = 0, any_classical = 0, kept = 0, use_default;
  char list[128] = "";

  out[0] = '\0';
  for (size_t i = 0; i < COUNT(hybrid); i++) {
    const int has = offers(groups, hybrid[i]);
    any_pq |= has;
    if (has || strcmp(hybrid[i], "X25519MLKEM768") == 0)
      append_item(out, len, ":", hybrid[i]);
  }
  for (const struct json *g = json_first(groups); g != NULL; g = json_next(g))
    any_classical |= is(json_string(json_member(g, "kind")), "classical");
  for (size_t i = 0; i < COUNT(classical); i++)
    kept += offers(groups, classical[i][0]);

  /* If tests got no answer, a group missing from the list may still be in use.  And having no classical group at all is
     only the operator's choice if the server does have post-quantum ones. */
  use_default = finding(pqc, "incomplete") != NULL || (kept == 0 && (any_classical || !any_pq));
  for (size_t i = 0; i < COUNT(classical); i++)
    if (offers(groups, classical[i][0]) || (use_default && i < 3) || (i == 0 && finding(pqc, "tls12-p384") != NULL) ||
        (i == 3 && has_p521_certificate(pqc)))
      append_item(list, sizeof(list), ":", classical[i][1]);
  if (list[0])
    append_item(out, len, "/", list);
}

static void describe_requirement(const struct tls_fix *fix, const char *with_groups, const char *with_tls13, const char *old_software, char *out, size_t len) {
  out[0] = '\0';
  if (fix->needs & NEED_GROUPS)
    append(out, len, with_groups);
  else if (fix->needs & NEED_PROTOCOLS)
    append(out, len, with_tls13);
  if (out[0] == '\0')
    return;
  if (old_software != NULL)
    append(out, len, old_software);
  if (fix->old_openssl)
    append(out, len, " The Server header shows an older OpenSSL: upgrade that first.");
  if (fix->old_openssl && (fix->needs & NEED_GROUPS) && fix->needs != NEED_GROUPS)
    append(out, len, " Until then, leave out the line with X25519MLKEM768.");
}

static void add_nginx(struct output *out, const struct tls_fix *fix, const char *server, int origin) {
  char config[CONFIG_MAX] = "", requires[512];
  if (fix->needs & NEED_PROTOCOLS)
    append(config, sizeof(config), fix->tls12 ? "ssl_protocols TLSv1.2 TLSv1.3;\n" : "ssl_protocols TLSv1.3;\n");
  if (fix->needs & NEED_CIPHERS)
    append(config, sizeof(config), CIPHERS_NOTE "ssl_ciphers " TLS12_CIPHERS ";\n");
  if (fix->needs & NEED_GROUPS) {
    append(config, sizeof(config), "ssl_ecdh_curve ");
    append(config, sizeof(config), fix->groups);
    append(config, sizeof(config), ";\n");
  }
  /* OpenResty's version starts with that of the nginx in it. */
  const char *version = starts_with(server, "nginx/") ? server + 6 : starts_with(server, "openresty/") ? server + 10 : "";
  describe_requirement(fix, "nginx 1.13.0 or later, with OpenSSL 3.5 or later.", "nginx 1.13.0 or later, with OpenSSL 1.1.1 or later.",
                       older(version, 1, 13, 0) ? " The Server header shows an older nginx: upgrade that first." : NULL, requires, sizeof(requires));
  /* In a server block these can be ignored: the connection starts with the settings of the default server. */
  add_fix(out, "nginx", &fix->ids,
          origin ? "nginx.conf on the origin server, in the http block. Replace lines that set the same there and in server blocks"
                 : "nginx.conf, in the http block. Replace lines that set the same there and in server blocks",
          config, requires, "nginx -t", "https://nginx.org/en/docs/http/ngx_http_ssl_module.html");
}

static void add_apache(struct output *out, const struct tls_fix *fix, const char *server, int origin) {
  char config[CONFIG_MAX] = "", requires[512];
  if (fix->needs & NEED_PROTOCOLS)
    append(config, sizeof(config), fix->tls12 ? "SSLProtocol -all +TLSv1.2 +TLSv1.3\n" : "SSLProtocol -all +TLSv1.3\n");
  if (fix->needs & NEED_CIPHERS)
    append(config, sizeof(config), CIPHERS_NOTE "SSLCipherSuite " TLS12_CIPHERS "\n");
  if (fix->needs & NEED_GROUPS) {
    append(config, sizeof(config), "SSLOpenSSLConfCmd Groups ");
    append(config, sizeof(config), fix->groups);
    append(config, sizeof(config), "\n");
  }
  describe_requirement(fix, "Apache httpd 2.4.36 or later, with OpenSSL 3.5 or later.", "Apache httpd 2.4.36 or later, with OpenSSL 1.1.1 or later.",
                       starts_with(server, "Apache/") && older(server + 7, 2, 4, 36) ? " The Server header shows an older httpd: upgrade that first." : NULL,
                       requires, sizeof(requires));
  add_fix(out, "Apache httpd", &fix->ids,
          origin ? "The TLS settings on the origin server, such as ssl.conf. Replace lines that set the same there and in virtual hosts"
                 : "The server's TLS settings, such as ssl.conf. Replace lines that set the same there and in virtual hosts",
          config, requires, "apachectl configtest", "https://httpd.apache.org/docs/2.4/mod/mod_ssl.html");
}

static void add_haproxy(struct output *out, const struct tls_fix *fix, int origin) {
  char config[CONFIG_MAX] = "global\n", requires[512];
  if (fix->needs & NEED_PROTOCOLS) {
    append(config, sizeof(config), "    ssl-default-bind-options ssl-min-ver ");
    append(config, sizeof(config), fix->tls12 ? "TLSv1.2" : "TLSv1.3");
    /* HAProxy has TLSv1.3 on unless a maximum turns it off; this undoes one in the global section. */
    append(config, sizeof(config), fix->tls13_missing ? " ssl-max-ver TLSv1.3\n" : "\n");
  }
  if (fix->needs & NEED_CIPHERS)
    append(config, sizeof(config), "    " CIPHERS_NOTE "    ssl-default-bind-ciphers " TLS12_CIPHERS "\n");
  if (fix->needs & NEED_GROUPS) {
    append(config, sizeof(config), "    ssl-default-bind-curves ");
    append(config, sizeof(config), fix->groups);
    append(config, sizeof(config), "\n");
  }
  describe_requirement(fix, "HAProxy 2.2 or later, built with OpenSSL 3.5 or later.", "HAProxy 1.8 or later, built with OpenSSL 1.1.1 or later.", NULL,
                       requires, sizeof(requires));
  add_fix(out, "HAProxy", &fix->ids,
          origin ? "haproxy.cfg on the origin server. Options on a bind line override these, so change them there too"
                 : "haproxy.cfg. Options on a bind line override these, so change them there too",
          config, requires, "haproxy -c -f /etc/haproxy/haproxy.cfg", "https://docs.haproxy.org/3.2/configuration.html#3.1-ssl-default-bind-options");
}

static void add_tls_fixes(struct output *out, const struct tls_fix *fix, int software, const char *server, int origin) {
  if (fix->needs == 0)
    return;
  if (software & NGINX)
    add_nginx(out, fix, server, origin);
  if (software & APACHE)
    add_apache(out, fix, server, origin);
  if (software & HAPROXY)
    add_haproxy(out, fix, origin);
}

static void assess_tls(struct output *out, const struct json *host, const struct json *pqc) {
  const char *server = json_string(json_member(pqc, "server"));
  const struct json *protocols = json_member(host, "protocols");
  struct tls_fix fix = {.tls12 = 1};
  int allowed = NEED_PROTOCOLS | NEED_CIPHERS | NEED_GROUPS;

  /* Nobody but the platform can change its settings. */
  if (json_string(json_member(pqc, "platform")) != NULL)
    return;
  if (json_member(host, "starttls") != NULL || (server == NULL && is_other_protocol(json_int(json_member(host, "port"), 0))))
    return;
  /* If post-quantum groups fail although the server or the client offers them, a group list doesn't repair that. */
  if (finding(pqc, "pq-group-unproven") || finding(pqc, "browser-offer-fails"))
    allowed &= ~NEED_GROUPS;

  for (size_t i = 0; i < COUNT(tls_rules); i++) {
    const char *severity = finding(pqc, tls_rules[i].id);
    const int needs = tls_rules[i].needs & allowed;
    if (severity == NULL || needs == 0 || (tls_rules[i].fail_only && strcmp(severity, "fail") != 0))
      continue;
    add_id(&fix.ids, tls_rules[i].id);
    fix.needs |= needs;
  }
  fix.tls13_missing = finding(pqc, "tls13") != NULL;

  /* Keep a server that only has TLSv1.3 besides the obsolete versions from gaining TLSv1.2. */
  const struct json *tls12 = json_member(protocols, "TLSv1.2");
  if (tls12 != NULL && !json_true(tls12) && json_true(json_member(protocols, "TLSv1.3")) && !finding(pqc, "incomplete"))
    fix.tls12 = 0;

  const char *openssl = server != NULL ? strstr(server, "OpenSSL/") : NULL;
  if (fix.needs & NEED_GROUPS)
    fix.old_openssl = finding(pqc, "old-openssl") != NULL; /* Not reported if ML-KEM works anyway. */
  else
    fix.old_openssl = openssl != NULL && older(openssl + 8, 1, 1, 1);
  choose_groups(pqc, fix.groups, sizeof(fix.groups));
  add_tls_fixes(out, &fix, detect_server(server), server, 0);
}

/* The server behind a CDN.  Its software isn't known, as the Server header is from what is in front. */
static void assess_origin(struct output *out, const struct json *pqc) {
  const char *severity = finding(pqc, "origin-pq-key-exchange");
  struct tls_fix fix = {.needs = NEED_GROUPS, .tls12 = 1};

  if (severity == NULL || strcmp(severity, "fail") != 0)
    return;
  add_id(&fix.ids, "origin-pq-key-exchange");
  if (json_string(json_member(json_member(pqc, "origin"), "group")) == NULL) { /* It has no TLSv1.3. */
    fix.needs |= NEED_PROTOCOLS;
    fix.tls13_missing = 1;
  }
  append(fix.groups, sizeof(fix.groups), "X25519MLKEM768/" DEFAULT_CLASSICAL);
  add_tls_fixes(out, &fix, ALL_SERVERS, NULL, 1);
}

/* Appends each name that the server offers, in the order of the table. */
static int keep_offered(const struct json *list, const char *const names[], size_t n, char *out, size_t len) {
  int kept = 0;
  for (size_t i = 0; i < n; i++)
    if (offers(list, names[i])) {
      append_item(out, len, ",", names[i]);
      kept++;
    }
  return kept;
}

static int offers_any(const struct json *list, const char *const names[], size_t n) {
  for (size_t i = 0; i < n; i++)
    if (offers(list, names[i]))
      return 1;
  return 0;
}

static void assess_ssh(struct output *out, const struct json *ssh) {
  static const char *const pq[] = {"mlkem768nistp256-sha256", "mlkem1024nistp384-sha384", "mlkem768-sha256", "mlkem1024-sha384",
                                   "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"};
  static const char *const classical[] = {"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
                                          "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
                                          "diffie-hellman-group14-sha256"};
  /* Those that KexAlgorithms controls; methods with GSSAPI have an option of their own. */
  static const char *const weak[] = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"};
  static const char *const keys[] = {"ssh-ed25519-cert-v01@openssh.com", "ecdsa-sha2-nistp256-cert-v01@openssh.com", "ecdsa-sha2-nistp384-cert-v01@openssh.com",
                                     "ecdsa-sha2-nistp521-cert-v01@openssh.com", "rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com",
                                     "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256",
                                     "ssh-mldsa44-ed25519@openssh.com", "ssh-mldsa44-ed25519"};
  const char *banner = json_string(json_member(ssh, "banner"));
  const struct json *kex = json_member(ssh, "key_exchange"), *host_keys = json_member(ssh, "host_keys");
  char config[CONFIG_MAX] = "", requires[512] = "";
  struct ids ids = {{NULL}, 0};
  int no_mlkem, weak_kex;

  if (!starts_with(banner, "SSH-2.0-OpenSSH_") && !starts_with(banner, "SSH-1.99-OpenSSH_"))
    return;
  const char *version = strstr(banner, "OpenSSH_") + 8;
  if (*version < '0' || *version > '9') /* "OpenSSH_for_Windows_9.5" has its files elsewhere. */
    return;

  /* If the method is in the list and the finding is there all the same, it doesn't work: that is no configuration error. */
  no_mlkem = json_first(kex) != NULL && finding(ssh, "ssh-pq-key-exchange") && !offers(kex, "mlkem768x25519-sha256");
  weak_kex = finding(ssh, "ssh-weak-key-exchange") && offers_any(kex, weak, COUNT(weak));
  if (no_mlkem || weak_kex) {
    append(config, sizeof(config), "KexAlgorithms ");
    char list[1024] = "";
    if (no_mlkem || offers(kex, "mlkem768x25519-sha256"))
      append(list, sizeof(list), "mlkem768x25519-sha256");
    keep_offered(kex, pq, COUNT(pq), list, sizeof(list));
    /* Where the only classical methods were weak ones, leave older clients something. */
    if (keep_offered(kex, classical, COUNT(classical), list, sizeof(list)) == 0 && weak_kex)
      append_item(list, sizeof(list), ",", "curve25519-sha256");
    append(config, sizeof(config), list);
    append(config, sizeof(config), "\n");
  }
  if (no_mlkem) {
    add_id(&ids, "ssh-pq-key-exchange");
    append(requires, sizeof(requires), "OpenSSH 9.9 or later.");
    if (older(version, 9, 9, 0)) {
      if (finding(ssh, "ssh-software"))
        add_id(&ids, "ssh-software");
      append(requires, sizeof(requires), " The banner shows an older one: upgrade first, unless 'ssh -Q kex' on the server lists mlkem768x25519-sha256.");
      if (weak_kex)
        append(requires, sizeof(requires), " Until then, leave that method out of the line.");
    }
  }
  if (weak_kex)
    add_id(&ids, "ssh-weak-key-exchange");

  if (finding(ssh, "ssh-weak-host-key")) {
    char list[1024] = "";
    /* ssh-rsa names the same RSA key as rsa-sha2, but with SHA-1.  A server with only ssh-dss needs a new key instead. */
    if (keep_offered(host_keys, keys, COUNT(keys), list, sizeof(list)) == 0 && offers(host_keys, "ssh-rsa")) {
      append(list, sizeof(list), "rsa-sha2-512,rsa-sha2-256");
      if (!no_mlkem)
        append(requires, sizeof(requires), older(version, 7, 2, 0) ? "OpenSSH 7.2 or later. The banner shows an older one: upgrade first." : "OpenSSH 7.2 or later.");
    }
    if (list[0]) {
      append(config, sizeof(config), "HostKeyAlgorithms ");
      append(config, sizeof(config), list);
      append(config, sizeof(config), "\n");
      add_id(&ids, "ssh-weak-host-key");
    }
  }
  if (ids.n > 0)
    add_fix(out, "OpenSSH", &ids, "/etc/ssh/sshd_config, above any Include or Match line: sshd uses the first value it finds", config, requires,
            "/usr/sbin/sshd -t", config[0] == 'K' ? "https://man.openbsd.org/sshd_config#KexAlgorithms" : "https://man.openbsd.org/sshd_config#HostKeyAlgorithms");
}

static void assess_ike(struct output *out, const struct json *ike) {
  const char *severity = finding(ike, "ike-pq-key-exchange");
  struct ids ids = {{"ike-pq-key-exchange"}, 1};
  /* With an ML-KEM exchange that doesn't complete, the proposal is there already. */
  if (severity == NULL || strcmp(severity, "fail") != 0 || finding(ike, "ike-pq-kex-unproven"))
    return;
  add_fix(out, "strongSwan", &ids, "swanctl.conf, in the connection's own section under connections",
          "# If you have a proposals line, put this proposal first in it and keep yours in place of 'default'.\n"
          "proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768,default\n",
          "strongSwan 6.0 or later with a plugin for ML-KEM, such as ml, on both ends. Other IKEv2 software has its own settings: a responder doesn't say what it is.",
          NULL, "https://docs.strongswan.org/docs/latest/config/proposals.html");
}

void fixes_add(struct json *host) {
  struct output out = {host, 0};
  const struct json *pqc = json_member(host, "pqc");

  assess_tls(&out, host, pqc);
  assess_origin(&out, pqc);
  assess_ssh(&out, json_member(host, "ssh"));
  assess_ike(&out, json_member(host, "ike"));
}

static void print_field(FILE *f, const char *name, const char *text) {
  if (text == NULL)
    return;
  fprintf(f, "  %-10s", name);
  json_write_text(f, text);
  fputc('\n', f);
}

/* One line at a time, as json_write_text() would show the line ends as \n. */
static void print_config(FILE *f, const char *config) {
  char *copy = malloc(strlen(config) + 1);
  if (copy == NULL)
    return;
  strcpy(copy, config);
  for (char *line = copy; *line;) {
    char *end = strchr(line, '\n');
    if (end != NULL)
      *end = '\0';
    fputs("    ", f);
    json_write_text(f, line);
    fputc('\n', f);
    if (end == NULL)
      break;
    line = end + 1;
  }
  free(copy);
}

/* 'host' may have been read from a file, so nothing in it is trusted. */
void fixes_print(FILE *f, const struct json *host, int colour) {
  const struct json *fix = json_first(json_member(host, "fixes"));
  if (fix == NULL)
    return;
  fprintf(f, "  %sConfiguration to paste:%s\n", colour ? "\033[1;34m" : "", colour ? "\033[0m" : "");
  for (; fix != NULL; fix = json_next(fix)) {
    const char *software = json_string(json_member(fix, "software")), *config = json_string(json_member(fix, "config"));
    const char *separator = "";
    if (software == NULL || config == NULL)
      continue;
    fputs(colour ? "\033[32m" : "", f);
    json_write_text(f, software);
    fputs(colour ? "\033[0m" : "", f);
    fputs(" (", f);
    for (const struct json *id = json_first(json_member(fix, "findings")); id != NULL; id = json_next(id)) {
      fputs(separator, f);
      json_write_text(f, json_string(id));
      separator = ", ";
    }
    fputs(")\n", f);
    print_field(f, "File:", json_string(json_member(fix, "file")));
    print_field(f, "Requires:", json_string(json_member(fix, "requires")));
    fputc('\n', f);
    print_config(f, config);
    fputc('\n', f);
    print_field(f, "Check:", json_string(json_member(fix, "check")));
    print_field(f, "Source:", json_string(json_member(fix, "source")));
    fputc('\n', f);
  }
}
