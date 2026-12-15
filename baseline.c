/* Comparison of two scans.  See baseline.h. */
#include "baseline.h"

#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "pqc.h"

/*
 * The rule behind every comparison here: a result that was good and can't be
 * confirmed any more is a regression, and a result that was bad and can't be
 * checked any more is not an improvement.  Only what was never tested before
 * gets the benefit of the doubt, and then the text says so.
 */

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static void *allocate(size_t n, size_t size) {
  void *p = calloc(n ? n : 1, size);
  if (p == NULL) {
    fprintf(stderr, "Out of memory.\n");
    abort();
  }
  return p;
}

static char *copy(const char *s) {
  size_t len = strlen(s);
  char *p = allocate(len + 1, 1);
  memcpy(p, s, len);
  return p;
}

static int same(const char *a, const char *b) {
  return a != NULL && b != NULL && strcmp(a, b) == 0;
}

static const char *text_of(const struct json *object, const char *key) {
  return json_string(json_member(object, key));
}

static size_t count_items(const struct json *container) {
  size_t n = 0;
  for (const struct json *i = json_first(container); i; i = json_next(i))
    n++;
  return n;
}

/* -1 if the member is missing, 1 if it is true.  Anything else counts as false. */
static int flag(const struct json *object, const char *key) {
  const struct json *m = json_member(object, key);
  return m == NULL ? -1 : json_true(m);
}

/* ---- Loading ---- */

struct json *baseline_load(const char *path, char *err, size_t err_len) {
  FILE *f = fopen(path, "rb");
  if (f == NULL) {
    snprintf(err, err_len, "could not be opened: %s", strerror(errno));
    return NULL;
  }
  struct json *doc = json_read(f, err, err_len);
  fclose(f);
  if (doc == NULL)
    return NULL;

  if (json_int(json_member(doc, "format"), 0) != 1)
    snprintf(err, err_len, "is not a --json file of format 1");
  else if (json_member(doc, "results") == NULL || json_get_array(doc, "results") == NULL)
    snprintf(err, err_len, "has no results array");
  else {
    long i = 0;
    const struct json *r = json_first(json_member(doc, "results"));
    /* An entry that matches no host would silently take a host out of the comparison. */
    for (; r && text_of(r, "host") && json_int(json_member(r, "port"), -1) >= 0; r = json_next(r))
      i++;
    if (r == NULL)
      return doc;
    snprintf(err, err_len, "has no host and port in result %ld", i + 1);
  }
  json_free(doc);
  return NULL;
}

/* ---- Hosts ---- */

/* A host that couldn't be reached has no "ssh", "ike" or "pqc" result, so its protocol isn't known. */
enum proto { TLS, SSH, IKE, N_PROTOS, UNKNOWN = N_PROTOS };
static const char *const proto_ids[] = {"tls", "ssh", "ike"};

enum state {
  NO_RESULT,    /* Not reached, or the scan stopped early. */
  INCONCLUSIVE, /* Reached, but with no usable result. */
  SCANNED,      /* A normal scan: it has no verdict. */
  ASSESSED,
};

struct host {
  const struct json *node;
  const struct json *section; /* "pqc", "ssh" or "ike", or NULL. */
  const char *name, *sni;
  long port;
  enum proto proto;
  enum state state;
  int rank;                   /* Of the verdict, or 0. */
  int connected;
  size_t index;
};

/*
 * Verdicts from worst to best.  "inconclusive" is left out on purpose: it isn't
 * a place on this scale but the lack of one.  Going to it loses a result, even
 * from "not-ready", so that is a regression.  Coming from it to "not-ready" or
 * "action-required" is one too, as the host may have been better; only coming
 * from it to a good verdict is an improvement.
 */
static int verdict_rank(const char *verdict) {
  static const enum pqc_verdict order[] = {PQC_NOT_READY, PQC_ACTION_REQUIRED, PQC_KEX_READY, PQC_FULL};
  for (size_t i = 0; i < COUNT(order); i++)
    if (same(verdict, pqc_verdict_id(order[i])))
      return (int)i + 1;
  return 0;
}
#define RANK_ACTION_REQUIRED 2
#define RANK_KEX_READY 3

/* 'ours' is 0 for the untrusted file.  There a verdict counts even if the rest contradicts it, as that asks more of this run. */
static void read_host(struct host *h, const struct json *node, size_t index, int ours) {
  static const char *const sections[] = {"pqc", "ssh", "ike"};
  const struct json *protocols = json_member(node, "protocols");
  const char *name = text_of(node, "host"), *sni = text_of(node, "sni");

  h->node = node;
  h->index = index;
  h->name = name ? name : "";
  h->sni = sni && sni[0] ? sni : h->name;
  h->port = json_int(json_member(node, "port"), 0);
  h->connected = flag(node, "connected") == 1;
  h->proto = UNKNOWN;
  for (int p = N_PROTOS - 1; p >= 0; p--)
    if (json_member(node, sections[p]) != NULL) {
      h->proto = (enum proto)p;
      h->section = json_member(node, sections[p]);
    }
  if (h->section != NULL) {
    h->rank = verdict_rank(text_of(h->section, "verdict"));
    if (ours && !h->connected)
      h->rank = 0;
    h->state = h->rank > 0 ? ASSESSED : INCONCLUSIVE;
  } else if (protocols != NULL) {
    int enabled = 0;
    h->proto = TLS;
    for (const struct json *v = json_first(protocols); v; v = json_next(v))
      enabled |= json_true(v);
    /* A server that refuses every version, current ones included, told us nothing. */
    if (ours && !h->connected)
      h->state = NO_RESULT;
    else if (!enabled && flag(protocols, "TLSv1.2") != -1 && flag(protocols, "TLSv1.3") != -1)
      h->state = INCONCLUSIVE;
    else
      h->state = SCANNED;
  }
}

static const char *verdict_of(const struct host *h) {
  if (h == NULL || h->section == NULL)
    return NULL;
  return h->rank > 0 ? text_of(h->section, "verdict") : pqc_verdict_id(PQC_INCONCLUSIVE);
}

/* Host names ignore case (RFC 4343).  strcasecmp() would depend on the locale. */
static int compare_names(const char *a, const char *b) {
  for (;; a++, b++) {
    int x = (unsigned char)*a, y = (unsigned char)*b;
    x = x >= 'A' && x <= 'Z' ? x + 32 : x;
    y = y >= 'A' && y <= 'Z' ? y + 32 : y;
    if (x != y || x == 0)
      return x - y;
  }
}

static int compare_endpoints(const struct host *a, const struct host *b) {
  int c = compare_names(a->name, b->name);
  if (c == 0)
    c = compare_names(a->sni, b->sni);
  return c ? c : (a->port > b->port) - (a->port < b->port);
}

static int by_endpoint(const void *pa, const void *pb) {
  const struct host *a = pa, *b = pb;
  int c = compare_endpoints(a, b);
  return c ? c : (a->index > b->index) - (a->index < b->index);
}

static struct host *read_hosts(const struct json *results, size_t *n, int ours) {
  size_t i = 0;
  struct host *hosts = allocate(count_items(results), sizeof(*hosts));
  for (const struct json *r = json_first(results); r; r = json_next(r), i++)
    read_host(&hosts[i], r, i, ours);
  *n = i;
  if (i > 0)
    qsort(hosts, i, sizeof(*hosts), by_endpoint);
  return hosts;
}

static int count_severity(const struct host *h, const char *severity) {
  int n = 0;
  for (const struct json *f = json_first(json_member(h->section, "findings")); f; f = json_next(f))
    n += same(text_of(f, "severity"), severity);
  return n;
}

/* The better of two earlier results for the same host; either may be NULL. */
static const struct host *better(const struct host *a, const struct host *b) {
  if (a == NULL || b == NULL)
    return a ? a : b;
  if (a->state != b->state)
    return a->state > b->state ? a : b;
  if (a->rank != b->rank)
    return a->rank > b->rank ? a : b;
  int fa = count_severity(a, "fail"), fb = count_severity(b, "fail");
  if (fa != fb)
    return fa < fb ? a : b;
  return count_severity(a, "warn") <= count_severity(b, "warn") ? a : b;
}

/* ---- One host ---- */

enum kind { REGRESSED, IMPROVED, CHANGED, N_KINDS };
static const char *const kind_ids[] = {"regressed", "improved", "changed"};

struct detail {
  struct detail *next;
  char *text;
};

struct comparison {
  const struct host *b, *a; /* Before and after. */
  struct detail *details[N_KINDS], **end[N_KINDS];
  size_t n[N_KINDS];
  int lost;      /* Had a result, and is inconclusive now: what is missing now says nothing more. */
  int recovered; /* The other way round. */
  int partial;   /* Some tests got no answer this time, so what is missing now may still be there. */
};

static void note(struct comparison *c, enum kind kind, const char *format, ...) JSON_PRINTF(3, 4);
static void note(struct comparison *c, enum kind kind, const char *format, ...) {
  char text[1024];
  va_list args;
  va_start(args, format);
  vsnprintf(text, sizeof(text), format, args);
  va_end(args);
  struct detail *d = allocate(1, sizeof(*d));
  d->text = copy(text);
  if (c->n[kind]++ == 0)
    c->details[kind] = d;
  else
    *c->end[kind] = d;
  c->end[kind] = &d->next;
}

/* Moves the details to the result, regressions first: some hosts have many. */
static void write_details(struct comparison *c, struct json *list) {
  for (int k = 0; k < N_KINDS; k++)
    for (struct detail *d = c->details[k], *next; d; d = next) {
      struct json *item = json_add_object(list, NULL);
      json_add_string(item, "kind", kind_ids[k]);
      json_add_string(item, "text", d->text);
      next = d->next;
      free(d->text);
      free(d);
    }
}

/* ---- Lists of algorithms ---- */

enum rating {
  NEUTRAL,
  GOOD,   /* Losing it is a regression: standard post-quantum algorithms. */
  INTERIM, /* Post-quantum, but not standard: losing it is fine once there is a GOOD one. */
  BAD,    /* Gaining it is a regression. */
};

struct item {
  char *name;
  enum rating rating;
};

struct set {
  struct item *items;
  size_t n, size;
  int present; /* The list was in the document. */
};

static void set_add(struct set *s, enum rating rating, const char *prefix, const char *name) {
  char text[256];
  if (name == NULL)
    return;
  if (s->n == s->size) {
    size_t size = s->size ? s->size * 2 : 16;
    struct item *bigger = allocate(size, sizeof(*bigger));
    if (s->n > 0)
      memcpy(bigger, s->items, s->n * sizeof(*bigger));
    free(s->items);
    s->items = bigger;
    s->size = size;
  }
  snprintf(text, sizeof(text), "%.120s%.120s", prefix, name);
  s->items[s->n].name = copy(text);
  s->items[s->n++].rating = rating;
}

static int compare_items(const void *pa, const void *pb) {
  const struct item *a = pa, *b = pb;
  int c = strcmp(a->name, b->name);
  return c ? c : (int)a->rating - (int)b->rating;
}

static void set_sort(struct set *s) {
  size_t n = 0;
  if (s->n == 0)
    return;
  qsort(s->items, s->n, sizeof(*s->items), compare_items);
  for (size_t i = 1; i < s->n; i++)
    if (compare_items(&s->items[n], &s->items[i]) == 0)
      free(s->items[i].name);
    else
      s->items[++n] = s->items[i];
  s->n = n + 1;
}

static void set_free(struct set *s) {
  for (size_t i = 0; i < s->n; i++)
    free(s->items[i].name);
  free(s->items);
}

static int set_has(const struct set *s, enum rating rating) {
  for (size_t i = 0; i < s->n; i++)
    if (s->items[i].rating == rating)
      return 1;
  return 0;
}

/* A few names, then how many more there are. */
struct names {
  char text[600];
  size_t n;
};

static void names_add(struct names *names, const char *name) {
  size_t len = strlen(names->text);
  if (names->n++ < 6)
    snprintf(names->text + len, sizeof(names->text) - len, "%s%.90s", len ? ", " : "", name);
}

static void note_names(struct comparison *c, enum kind kind, const char *what, const char *change, const struct names *names) {
  if (names->n == 0)
    return;
  if (names->n > 6)
    note(c, kind, "%s %s: %s and %lu more", what, change, names->text, (unsigned long)names->n - 6);
  else
    note(c, kind, "%s %s: %s", what, change, names->text);
}

/* Compares and frees two sets.  'what' and 'verb' make texts such as "Key exchange groups no longer accepted: ...". */
static void compare_sets(struct comparison *c, struct set *b, struct set *a, const char *what, const char *verb) {
  struct names lost[N_KINDS], gained[N_KINDS], untested, not_before;
  char no_longer[64], newly[64];

  memset(lost, 0, sizeof(lost));
  memset(gained, 0, sizeof(gained));
  memset(&untested, 0, sizeof(untested));
  memset(&not_before, 0, sizeof(not_before));
  snprintf(no_longer, sizeof(no_longer), "no longer %s", verb);
  snprintf(newly, sizeof(newly), "newly %s", verb);
  set_sort(b);
  set_sort(a);
  /* An inconclusive result has empty lists because nothing could be read. */
  if (b->n == 0 && b->present && c->b->state < SCANNED)
    b->present = 0;
  /* An empty list may also mean that reading it failed, so it doesn't prove that something bad is gone. */
  a->present = a->n > 0;
  const int good_now = set_has(a, GOOD), good_before = set_has(b, GOOD);

  for (size_t i = 0, k = 0; i < b->n || k < a->n;) {
    int order = i == b->n ? 1 : k == a->n ? -1 : compare_items(&b->items[i], &a->items[k]);
    if (order == 0) {
      i++;
      k++;
    } else if (order < 0) {
      const struct item *item = &b->items[i++];
      if (c->lost)
        continue;
      if (item->rating == GOOD || (item->rating == INTERIM && !good_now))
        names_add(&lost[REGRESSED], item->name);
      else if (!a->present)
        names_add(&untested, item->name);
      else
        names_add(&lost[item->rating == BAD && !c->partial ? IMPROVED : CHANGED], item->name);
    } else {
      const struct item *item = &a->items[k++];
      if (item->rating == BAD)
        names_add(b->present ? &gained[REGRESSED] : &not_before, item->name);
      else if (b->present && !c->lost)
        names_add(&gained[item->rating == GOOD || (item->rating == INTERIM && !good_before) ? IMPROVED : CHANGED], item->name);
    }
  }
  for (int k = 0; k < N_KINDS; k++) {
    note_names(c, (enum kind)k, what, no_longer, &lost[k]);
    note_names(c, (enum kind)k, what, newly, &gained[k]);
  }
  note_names(c, CHANGED, what, "not seen this time", &untested);
  char seen[96];
  snprintf(seen, sizeof(seen), "now %s, but not tested before", verb);
  note_names(c, CHANGED, what, seen, &not_before);
  set_free(b);
  set_free(a);
}

/* The TLS groups of a --pqc scan, or else those of a normal one. */
static void tls_groups(const struct host *h, int basic, struct set *s) {
  const struct json *list = json_member(h->section, "groups");
  const int pqc = h->section != NULL;

  if (!pqc)
    list = json_member(h->node, "groups");
  s->present = list != NULL;
  for (const struct json *i = json_first(list); i; i = json_next(i)) {
    const char *name = text_of(i, "name"), *id = text_of(i, "id");
    const struct pqc_group *g = NULL;
    if (id != NULL) {
      unsigned long n = strtoul(id, NULL, 16);
      g = n <= 0xffff ? pqc_group_lookup((uint16_t)n) : NULL;
    }
    if (g == NULL && name != NULL)
      g = pqc_group_by_name(name);
    if (g != NULL)
      name = g->name;
    enum rating r = g == NULL ? NEUTRAL : g->kind == PQC_GROUP_HYBRID || g->kind == PQC_GROUP_PURE ? GOOD :
                    g->kind == PQC_GROUP_DRAFT ? INTERIM : g->kind == PQC_GROUP_OBSOLETE ? BAD : NEUTRAL;
    const char *prefix = "";
    if (pqc && same(text_of(i, "kind"), "unproven")) {
      r = BAD; /* No handshake with it completes, so it doesn't count as accepted. */
      prefix = "unproven ";
    } else if (!pqc && r == NEUTRAL && same(text_of(i, "strength"), "weak"))
      r = BAD;
    if (!basic || r == GOOD || r == INTERIM)
      set_add(s, r, prefix, name);
  }
}

static void tls_certificates(const struct host *h, struct set *s) {
  const struct json *list = json_member(h->section, "chains");
  char text[200];

  s->present = list != NULL;
  for (const struct json *chain = json_first(list); chain; chain = json_next(chain)) {
    if (flag(chain, "trusted") == 0)
      set_add(s, BAD, "", "a chain without a trusted root");
    if (text_of(chain, "verify_error"))
      set_add(s, BAD, "", "a chain that does not verify");
    for (const struct json *cert = json_first(json_member(chain, "certificates")); cert; cert = json_next(cert)) {
      const char *key = text_of(cert, "key"), *sig = text_of(cert, "signature");
      snprintf(text, sizeof(text), "%.60s key signed with %.60s", key ? key : "unknown", sig ? sig : "unknown");
      set_add(s, NEUTRAL, "", text);
    }
  }
  if (h->section != NULL)
    return;

  list = json_member(h->node, "certificates");
  s->present = list != NULL;
  for (const struct json *cert = json_first(list); cert; cert = json_next(cert)) {
    const struct json *key = json_member(cert, "key");
    const char *type = text_of(key, "type"), *sig = text_of(cert, "signature_algorithm");
    if (flag(cert, "expired") == 1)
      set_add(s, BAD, "", "an expired certificate");
    if (flag(cert, "not_yet_valid") == 1)
      set_add(s, BAD, "", "a certificate that is not valid yet");
    snprintf(text, sizeof(text), "%.40s %ld key signed with %.60s", type ? type : "unknown", json_int(json_member(key, "bits"), 0), sig ? sig : "unknown");
    set_add(s, NEUTRAL, "", text);
  }
}

static void tls_ciphers(const struct host *h, struct set *s) {
  const struct json *list = json_member(h->node, "ciphers");
  s->present = list != NULL;
  for (const struct json *i = json_first(list); i; i = json_next(i)) {
    const char *version = text_of(i, "protocol"), *strength = text_of(i, "strength");
    char prefix[48];
    snprintf(prefix, sizeof(prefix), "%.40s ", version ? version : "TLS");
    set_add(s, same(strength, "weak") || same(strength, "null") || same(strength, "anonymous") ? BAD : NEUTRAL, prefix, text_of(i, "name"));
  }
}

/* The kinds come from this program rather than from the file, which may be older. */
static void ssh_list(const struct host *h, const char *key, const char *(*kind_of)(const char *), struct set *s) {
  const struct json *list = json_member(h->section, key);
  s->present = list != NULL;
  for (const struct json *i = json_first(list); i; i = json_next(i)) {
    const char *name = kind_of ? text_of(i, "name") : json_string(i);
    const char *kind = kind_of && name ? kind_of(name) : "";
    set_add(s, same(kind, "mlkem") || same(kind, "pq") ? GOOD : same(kind, "mlkem-draft") || same(kind, "sntrup") ? INTERIM :
            same(kind, "weak") ? BAD : NEUTRAL, "", name);
  }
}

static int mlkem_size(const char *name) {
  static const int sizes[] = {1024, 768, 512};
  for (size_t i = 0; name && i < COUNT(sizes); i++) {
    char text[16];
    snprintf(text, sizeof(text), "ML-KEM-%d", sizes[i]);
    if (strcmp(name, text) == 0)
      return sizes[i];
  }
  return 0;
}

/* The largest ML-KEM an IKEv2 responder chose, or 0. */
static int ike_mlkem(const struct host *h) {
  int best = mlkem_size(text_of(h->section, "key_exchange"));
  for (const struct json *i = json_first(json_member(h->section, "additional_key_exchanges")); i; i = json_next(i)) {
    int n = mlkem_size(text_of(i, "name"));
    best = n > best ? n : best;
  }
  return best;
}

static void ike_algorithms(const struct host *h, struct set *s) {
  static const char *const keys[] = {"encryption", "prf", "integrity", "key_exchange"};
  static const char *const names[] = {"encryption ", "PRF ", "integrity ", "key exchange "};
  for (size_t i = 0; i < COUNT(keys); i++) {
    const char *name = text_of(h->section, keys[i]);
    if (name == NULL || mlkem_size(name) == 0)
      set_add(s, NEUTRAL, names[i], name);
  }
  for (const struct json *i = json_first(json_member(h->section, "additional_key_exchanges")); i; i = json_next(i))
    if (mlkem_size(text_of(i, "name")) == 0)
      set_add(s, NEUTRAL, names[3], text_of(i, "name"));
  if (flag(h->section, "intermediate") == 1)
    set_add(s, NEUTRAL, "", "IKE_INTERMEDIATE");
  s->present = s->n > 0;
}

/* ---- Protocol versions and the other checks of a normal scan ---- */

static void compare_versions(struct comparison *c) {
  static const char *const old[] = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"};
  const struct json *b = json_member(c->b->node, "protocols"), *a = json_member(c->a->node, "protocols");
  struct names on, off, off_maybe, on_untested, good_lost;

  memset(&on, 0, sizeof(on));
  memset(&off, 0, sizeof(off));
  memset(&off_maybe, 0, sizeof(off_maybe));
  memset(&on_untested, 0, sizeof(on_untested));
  memset(&good_lost, 0, sizeof(good_lost));
  for (size_t i = 0; i < COUNT(old); i++) {
    int was = flag(b, old[i]), is = flag(a, old[i]);
    /* A host that was tried before, but gave no result, may not have had it enabled. */
    if (is == 1 && (was == 0 || (was == -1 && c->b->state == NO_RESULT)))
      names_add(&on, old[i]);
    else if (is == 1 && was == -1)
      names_add(&on_untested, old[i]);
    else if (c->lost)
      continue;
    else if (was == 0 && is == -1)
      names_add(&good_lost, old[i]);
    else if (was == 1 && is != 1)
      names_add(is == 0 && !c->partial ? &off : &off_maybe, old[i]);
  }
  note_names(c, REGRESSED, "Old protocol versions", "now enabled", &on);
  note_names(c, REGRESSED, "Old protocol versions", "disabled before, but not tested this time", &good_lost);
  note_names(c, IMPROVED, "Old protocol versions", "now disabled", &off);
  note_names(c, CHANGED, "Old protocol versions", "enabled before, but not confirmed this time", &off_maybe);
  note_names(c, CHANGED, "Old protocol versions", "enabled, but not tested before", &on_untested);
  if (c->lost)
    return;

  int was = flag(b, "TLSv1.3"), is = flag(a, "TLSv1.3");
  if (was == 1 && is != 1)
    note(c, REGRESSED, "TLSv1.3 %s; post-quantum key exchange needs it", is == 0 ? "is no longer enabled" : "was enabled before, but not tested this time");
  else if (was == 0 && is == 1)
    note(c, IMPROVED, "TLSv1.3 is now enabled");
  was = flag(b, "TLSv1.2");
  is = flag(a, "TLSv1.2");
  if (was != -1 && was != is)
    note(c, CHANGED, "TLSv1.2 %s", is == 1 ? "is now enabled" : is == 0 ? "is now disabled" : "was not tested this time");
}

/* 1 if vulnerable or insecure, 0 if not, -1 if not tested. */
static int insecure(const struct json *host, size_t check) {
  if (check == 0) {
    const struct json *list = json_member(host, "heartbleed");
    int found = 0;
    for (const struct json *i = json_first(list); i; i = json_next(i))
      found |= flag(i, "vulnerable") == 1;
    return list ? found : -1;
  }
  if (check == 1)
    return flag(host, "compression");
  if (check == 2) {
    const struct json *r = json_member(host, "renegotiation");
    return r ? flag(r, "supported") == 1 && flag(r, "secure") != 1 : -1;
  }
  int scsv = flag(host, "fallback_scsv");
  return scsv < 0 ? -1 : !scsv;
}

static void compare_checks(struct comparison *c) {
  static const char *const names[] = {"Heartbleed", "TLS compression", "renegotiation", "TLS Fallback SCSV"};
  static const char *const bad[] = {"vulnerable to Heartbleed", "using TLS compression (CRIME)", "accepting insecure renegotiation", "without TLS Fallback SCSV"};
  struct names skipped;

  memset(&skipped, 0, sizeof(skipped));
  for (size_t i = 0; i < COUNT(bad); i++) {
    int was = insecure(c->b->node, i), is = insecure(c->a->node, i);
    if (is == 1 && was == 0)
      note(c, REGRESSED, "Now %s", bad[i]);
    else if (is == 1 && was == -1)
      note(c, CHANGED, "Now %s, but this was not tested before", bad[i]);
    else if (is == 0 && was == 1 && !c->partial)
      note(c, IMPROVED, "No longer %s", bad[i]);
    else if (is == 0 && was == 1)
      note(c, CHANGED, "It was %s before; this scan could not check everything", bad[i]);
    else if (was != -1 && is == -1 && !c->lost) /* Some only apply to a server with certain versions. */
      names_add(&skipped, names[i]);
  }
  note_names(c, CHANGED, "Checks", "not made this time", &skipped);
}

/* ---- Findings ---- */

struct finding {
  const char *id, *text;
  int severity;
  size_t index;
};

static int severity_of(const char *s, int otherwise) {
  for (int i = PQC_PASS; i <= PQC_FAIL; i++)
    if (same(s, pqc_severity_id((enum pqc_severity)i)))
      return i;
  return otherwise;
}

/* The same finding together, the most severe first. */
static int by_id(const void *pa, const void *pb) {
  const struct finding *a = pa, *b = pb;
  int c = strcmp(a->id, b->id);
  if (c == 0)
    c = b->severity - a->severity;
  return c ? c : (a->index > b->index) - (a->index < b->index);
}

/* A severity that can't be read becomes 'otherwise': the caller picks the one that can't hide a regression. */
static struct finding *read_findings(const struct host *h, size_t *n, int otherwise) {
  const struct json *list = json_member(h->section, "findings");
  struct finding *out = allocate(count_items(list), sizeof(*out));
  *n = 0;
  for (const struct json *i = json_first(list); i; i = json_next(i)) {
    struct finding *f = &out[*n];
    const char *id = text_of(i, "id"), *text = text_of(i, "text");
    f->id = id ? id : "unnamed";
    f->text = text ? text : "no text";
    f->severity = severity_of(text_of(i, "severity"), otherwise);
    f->index = (*n)++;
  }
  if (*n > 0)
    qsort(out, *n, sizeof(*out), by_id);
  return out;
}

static const char *policy_id(const struct host *h) {
  return text_of(json_member(h->section, "policy"), "id");
}

/* Whether 'then' had the test behind a finding that 'now' lacks.  Only tests that are asked for with an option matter here. */
static int test_missing(const char *id, const struct host *now, const struct host *then) {
  if (strcmp(id, "quic-pq-key-exchange") == 0)
    return json_member(now->section, "quic") == NULL && json_member(then->section, "quic") != NULL;
  if (strcmp(id, "origin-pq-key-exchange") == 0)
    return json_member(now->section, "origin") == NULL && json_member(then->section, "origin") != NULL;
  if (strcmp(id, "policy-deadline") == 0)
    return policy_id(then) != NULL && !same(policy_id(now), policy_id(then));
  if (strcmp(id, "ike-pq-kex-unproven") == 0 || strcmp(id, "ike-pq-key-exchange") == 0)
    /* Without ML-KEM there is no exchange to prove: then the proof is missing because the result is worse. */
    return json_member(now->section, "kex_proof") == NULL && json_member(then->section, "kex_proof") != NULL && ike_mlkem(now) > 0 && ike_mlkem(then) > 0;
  return 0;
}

/* Whether this run really checked what a finding is about, so that its absence or a lower severity is good news. */
static int is_confirmed(const struct comparison *c, const char *id) {
  static const char *const chain_ids[] = {"p256-ca", "p256-ca-alternate", "leaf-key", "weak-certificate", "chain-invalid", "certificate-lifetime", "pq-authentication"};
  const struct json *now = c->a->section;

  if (c->partial)
    return 0;
  if (strcmp(id, "quic-pq-key-exchange") == 0)
    return flag(json_member(now, "quic"), "answered") == 1 && text_of(json_member(now, "quic"), "group") != NULL;
  if (strcmp(id, "origin-pq-key-exchange") == 0)
    return flag(json_member(now, "origin"), "answered") == 1;
  if (strcmp(id, "policy-deadline") == 0)
    for (const struct json *r = json_first(json_member(json_member(now, "policy"), "requirements")); r; r = json_next(r))
      if (same(text_of(r, "status"), "unknown"))
        return 0;
  for (size_t i = 0; i < COUNT(chain_ids); i++)
    if (strcmp(id, chain_ids[i]) == 0) {
      if (json_first(json_member(now, "chains")) == NULL)
        return 0;
      if (i < 2 && same(text_of(json_member(json_member(now, "profiles"), "chrome-2027-03-15"), "met"), "unknown"))
        return 0;
    }
  return 1;
}

static int compare_strings(const void *a, const void *b) {
  return strcmp(*(char *const *)a, *(char *const *)b);
}

/* Rewrites a text as its sorted words, without whole numbers: a count of days and the order of a list are not news. */
static char *essence(const char *text) {
  static const char separators[] = " \t\r\n,;()";
  char *buf = copy(text);
  char **words = allocate(strlen(text) / 2 + 1, sizeof(*words));
  char *out = allocate(strlen(text) + 2, 1), *end = out;
  size_t n = 0;

  for (char *p = buf; *p;) {
    size_t len = strcspn(p, separators);
    int last = p[len] == '\0';
    p[len] = '\0';
    if (len > 0 && strspn(p, "0123456789-") != len)
      words[n++] = p;
    p += len + (last ? 0 : 1);
  }
  if (n > 0)
    qsort(words, n, sizeof(*words), compare_strings);
  for (size_t i = 0; i < n; i++) {
    size_t len = strlen(words[i]);
    memcpy(end, words[i], len);
    end += len;
    *end++ = ' ';
  }
  free(words);
  free(buf);
  return out;
}

/* Reports a finding whose text says something else at the same severity, such as another CA. */
static void compare_texts(struct comparison *c, const struct finding *b, const struct finding *a, size_t n) {
  size_t same_texts = 0;
  for (size_t i = 0; i < n && strcmp(b[i].text, a[i].text) == 0; i++)
    same_texts++;
  if (same_texts == n)
    return;
  char **was = allocate(n, sizeof(*was)), **is = allocate(n, sizeof(*is));
  for (size_t i = 0; i < n; i++) {
    was[i] = essence(b[i].text);
    is[i] = essence(a[i].text);
  }
  qsort(was, n, sizeof(*was), compare_strings);
  qsort(is, n, sizeof(*is), compare_strings);
  size_t k = 0; /* The first text that is new. */
  for (size_t i = 0; i < n && k < n;) {
    int order = strcmp(was[i], is[k]);
    if (order > 0)
      break;
    i++;
    k += order == 0;
  }
  if (k < n) {
    const struct finding *f = &a[0];
    for (size_t i = 0; i < n; i++) { /* Find the text it came from. */
      char *e = essence(a[i].text);
      if (strcmp(e, is[k]) == 0)
        f = &a[i];
      free(e);
    }
    note(c, CHANGED, "%.100s (%s) changed: %.500s", f->id, pqc_severity_id((enum pqc_severity)f->severity), f->text);
  }
  for (size_t i = 0; i < n; i++) {
    free(was[i]);
    free(is[i]);
  }
  free(was);
  free(is);
}

/* Whether the server had no post-quantum key exchange at all.  It then couldn't have a warning about how it uses it, so
   getting one along with the key exchange is not a step back. */
static int had_no_pq(const struct host *h) {
  for (const struct json *f = json_first(json_member(h->section, "findings")); f; f = json_next(f)) {
    const char *id = text_of(f, "id"), *severity = text_of(f, "severity");
    if (id != NULL && severity != NULL && strcmp(id, "pq-key-exchange") == 0 && strcmp(severity, "fail") == 0)
      return 1;
  }
  return 0;
}

/* Compares all findings with one id; either list may be empty, but not both. */
static void compare_finding(struct comparison *c, const struct finding *b, size_t nb, const struct finding *a, size_t na) {
  const char *id = nb ? b[0].id : a[0].id;
  const int worst_before = nb ? b[0].severity : -1, worst = na ? a[0].severity : -1;
  const char *was = nb ? pqc_severity_id((enum pqc_severity)worst_before) : "", *is = na ? pqc_severity_id((enum pqc_severity)worst) : "";
  size_t cb[4] = {0}, ca[4] = {0}; /* How many are at least this severe. */

  for (size_t i = 0; i < nb; i++)
    for (int s = 0; s <= b[i].severity; s++)
      cb[s]++;
  for (size_t i = 0; i < na; i++)
    for (int s = 0; s <= a[i].severity; s++)
      ca[s]++;

  if (memcmp(ca, cb, sizeof(ca)) == 0) {
    if (!c->lost)
      compare_texts(c, b, a, na);
    return;
  }

  /* Different tests, so the severities can't be compared. */
  if (c->b->section && test_missing(id, c->b, c->a)) {
    if (strcmp(id, "policy-deadline") == 0 && policy_id(c->b))
      note(c, CHANGED, "policy-deadline is now %s, but the earlier scan used another --policy (%.40s): %.500s", is, policy_id(c->b), na ? a[0].text : "");
    else if (na > 0)
      note(c, CHANGED, "%.100s was not tested before. It is now %s: %.500s", id, is, a[0].text);
    return;
  }
  if (test_missing(id, c->a, c->b)) {
    if (worst_before == PQC_PASS && na == 0 && !c->lost)
      note(c, REGRESSED, "%.100s passed before, but was not tested this time", id);
    else if (!c->lost)
      note(c, CHANGED, "%.100s was %s before, but was not tested this time", id, was);
    return;
  }

  int level = PQC_FAIL;
  while (level > PQC_PASS && ca[level] <= cb[level])
    level--;
  if (level > PQC_PASS) {
    const char *name = pqc_severity_id((enum pqc_severity)level), *text = a[ca[level] - 1].text;
    if (nb == 0) {
      /* A host without earlier findings was tried, so a FAIL may be new.  A WARN is only news if there was something to compare. */
      int known = json_member(c->b->section, "findings") != NULL || c->b->state == ASSESSED;
      if (level == PQC_INFO) {
        if (known && !c->recovered && !c->lost)
          note(c, CHANGED, "%.100s is now reported (info): %.500s", id, text);
      } else if (level == PQC_WARN && strcmp(id, "pq-preference") == 0 && had_no_pq(c->b))
        note(c, CHANGED, "%.100s (warn) applies now that there is post-quantum key exchange: %.500s", id, text);
      else if (level == PQC_WARN && (!known || c->recovered))
        note(c, CHANGED, "%.100s (warn) could not be tested before: %.500s", id, text);
      else
        note(c, REGRESSED, "New %s finding %.100s: %.500s", name, id, text);
    } else if (worst > worst_before)
      note(c, REGRESSED, "%.100s went from %s to %s: %.500s", id, was, is, text);
    else if (level > PQC_INFO || na <= nb)
      note(c, REGRESSED, "%.100s is reported more often as %s or worse (%lu, before %lu): %.500s", id, name, (unsigned long)ca[level], (unsigned long)cb[level], text);
    else if (!c->lost)
      note(c, CHANGED, "%.100s is reported more often (%lu, before %lu): %.500s", id, (unsigned long)na, (unsigned long)nb, text);
  }
  if (c->lost)
    return;

  level = PQC_FAIL;
  while (level > PQC_PASS && ca[level] >= cb[level])
    level--;
  if (level > PQC_PASS) {
    /* An info that is gone was neither good nor bad. */
    enum kind kind = level == PQC_INFO && na < nb ? CHANGED : is_confirmed(c, id) ? IMPROVED : CHANGED;
    const char *doubt = kind == CHANGED && level > PQC_INFO ? ", but this scan could not check everything" : "";
    if (na == 0)
      note(c, kind, "%.100s is no longer reported (it was %s)%s", id, was, doubt);
    else if (worst < worst_before)
      note(c, kind, "%.100s went from %s to %s%s", id, was, is, doubt);
    else
      note(c, kind, "%.100s is reported less often as %s or worse (%lu, before %lu)%s", id, pqc_severity_id((enum pqc_severity)level), (unsigned long)ca[level],
           (unsigned long)cb[level], doubt);
  } else if (na < nb && ca[PQC_INFO] <= cb[PQC_INFO]) {
    /* Only passes are missing.  One of them is about TLSv1.2, and goes with it. */
    if (strcmp(id, "tls12-p384") != 0 || flag(json_member(c->a->node, "protocols"), "TLSv1.2") != 0)
      note(c, REGRESSED, "%.100s passed before, but could not be confirmed this time", id);
  }
}

static void compare_findings(struct comparison *c) {
  size_t nb, na, i = 0, k = 0;
  struct finding *b = read_findings(c->b, &nb, PQC_PASS), *a = read_findings(c->a, &na, PQC_FAIL);

  while (i < nb || k < na) {
    int order = i == nb ? 1 : k == na ? -1 : strcmp(b[i].id, a[k].id);
    const char *id = order <= 0 ? b[i].id : a[k].id;
    size_t end_b = i, end_a = k;
    while (end_b < nb && strcmp(b[end_b].id, id) == 0)
      end_b++;
    while (end_a < na && strcmp(a[end_a].id, id) == 0)
      end_a++;
    compare_finding(c, b + i, end_b - i, a + k, end_a - k);
    i = end_b;
    k = end_a;
  }
  free(b);
  free(a);
}

/* ---- Verdicts ---- */

/*
 * Whether the worse verdict of 'bad' comes only from tests that 'good' didn't
 * have.  "action-required" needs a FAIL finding, so every one has to belong to
 * such a test.  For IKEv2 it is a failed proof, which makes it "not-ready".
 */
static int explained_by_tests(const struct host *bad, const struct host *good) {
  int found = 0;
  if (good->rank < RANK_KEX_READY || bad->proto == SSH || (bad->proto == TLS && bad->rank != RANK_ACTION_REQUIRED))
    return 0;
  for (const struct json *f = json_first(json_member(bad->section, "findings")); f; f = json_next(f)) {
    const char *id = text_of(f, "id");
    if (severity_of(text_of(f, "severity"), PQC_FAIL) != PQC_FAIL)
      continue;
    if (id == NULL || !test_missing(id, good, bad))
      return 0;
    found = 1;
  }
  return found && (bad->proto == TLS || ike_mlkem(bad) >= ike_mlkem(good));
}

static void compare_verdicts(struct comparison *c) {
  const struct host *b = c->b, *a = c->a;
  const char *was = verdict_of(b), *is = verdict_of(a);

  if (a->rank < b->rank) {
    if (explained_by_tests(a, b))
      note(c, CHANGED, "The verdict went from %s to %s because of tests that the earlier scan did not run", was, is);
    else
      note(c, REGRESSED, "The verdict went from %s to %s", was, is);
  } else if (a->rank > b->rank) {
    if (explained_by_tests(b, a))
      note(c, CHANGED, "The verdict went from %s to %s because some tests were not run this time", was, is);
    else if (c->partial)
      note(c, CHANGED, "The verdict went from %s to %s, but some tests got no answer this time", was, is);
    else
      note(c, IMPROVED, "The verdict went from %s to %s", was, is);
  }
}

/* ---- Key exchanges that were tried out ---- */

enum { NO_PROOF = -1, PROOF_FAILED, PROOF_UNVERIFIED, PROOF_PROVEN };

static int proof_result(const struct json *proof, int otherwise) {
  const char *r = text_of(proof, "result");
  if (proof == NULL)
    return NO_PROOF;
  return same(r, "proven") ? PROOF_PROVEN : same(r, "failed") ? PROOF_FAILED : same(r, "unverified") || same(r, "untested") ? PROOF_UNVERIFIED : otherwise;
}

static void compare_proof(struct comparison *c, const char *name, const struct json *b, const struct json *a) {
  static const char *const texts[] = {"failed", "could not be verified", "was proven"};
  int was = proof_result(b, PROOF_PROVEN), is = proof_result(a, PROOF_FAILED);
  if (name == NULL)
    name = "the post-quantum algorithm";
  if (was == NO_PROOF || was == is || (is == NO_PROOF && c->lost))
    return; /* If it is new, the findings tell. */
  if (is == NO_PROOF)
    note(c, was == PROOF_PROVEN ? REGRESSED : CHANGED, "A complete exchange with %.100s %s before, and was not tested this time", name, texts[was]);
  else if (is < was)
    note(c, REGRESSED, "A complete exchange with %.100s %s before, and now %s", name, texts[was], texts[is]);
  else
    note(c, is == PROOF_PROVEN ? IMPROVED : CHANGED, "A complete exchange with %.100s %s before, and now %s", name, texts[was], texts[is]);
}

static void compare_ssh_proofs(struct comparison *c) {
  const struct json *now = json_member(c->a->section, "kex_proofs");
  for (const struct json *b = json_first(json_member(c->b->section, "kex_proofs")); b; b = json_next(b)) {
    const char *name = text_of(b, "kex");
    const struct json *a = json_first(now); /* This run has three at most. */
    while (a != NULL && !same(text_of(a, "kex"), name))
      a = json_next(a);
    compare_proof(c, name, b, a);
  }
  const struct json *b = json_member(c->b->section, "host_key_proof");
  compare_proof(c, text_of(b, "host_key"), b, json_member(c->a->section, "host_key_proof"));
}

static void compare_ike(struct comparison *c) {
  struct set b = {0}, a = {0};
  int was = ike_mlkem(c->b), is = ike_mlkem(c->a);

  /* A responder shows only its choice, so a larger ML-KEM in place of a smaller one is not a loss. */
  if (is < was && !c->lost) {
    if (is > 0)
      note(c, REGRESSED, "ML-KEM-%d is no longer chosen, only ML-KEM-%d", was, is);
    else
      note(c, REGRESSED, "ML-KEM-%d is no longer chosen", was);
  } else if (is > was && c->b->state == ASSESSED)
    note(c, IMPROVED, "ML-KEM-%d is now chosen", is);
  compare_proof(c, text_of(json_member(c->b->section, "kex_proof"), "kex"), json_member(c->b->section, "kex_proof"), json_member(c->a->section, "kex_proof"));
  ike_algorithms(c->b, &b);
  ike_algorithms(c->a, &a);
  compare_sets(c, &b, &a, "IKEv2 algorithms", "chosen");
}

/* ---- Guidance ---- */

static void compare_guidance(struct comparison *c) {
  const struct json *b = json_member(c->b->section, "profiles"), *a = json_member(c->a->section, "profiles");
  for (const struct json *p = json_first(b); p; p = json_next(p)) {
    const char *id = json_key(p), *was = text_of(p, "met");
    const struct json *now = json_member(a, id);
    const char *is = text_of(now, "met"), *missing = text_of(now, "missing"), *name = text_of(now, "name");
    if (id == NULL || same(is, was))
      continue;
    name = name ? name : id;
    if (same(was, "yes") && c->lost && !same(is, "no"))
      continue;
    if (same(was, "yes"))
      note(c, REGRESSED, "No longer %s: %.100s%s%.500s", is ? (strcmp(is, "no") == 0 ? "meets" : "known to meet") : "tested", name, missing ? " - " : "", missing ? missing : "");
    else if (same(is, "yes"))
      note(c, IMPROVED, "Now meets: %.100s", name);
    else if (!c->lost && !c->recovered)
      note(c, CHANGED, "%.100s: %s", name, same(is, "no") ? "now known not to be met" : "could not be checked this time");
  }
}

/* ---- Putting a host together ---- */

static void compare_host(struct comparison *c) {
  const struct host *b = c->b, *a = c->a;
  struct set sb[6], sa[6];

  if (a->state == NO_RESULT) {
    if (b->state < SCANNED && b->connected <= a->connected) {
      if (b->state == INCONCLUSIVE)
        note(c, CHANGED, "It was inconclusive before, and gave no result this time");
      return;
    }
    note(c, REGRESSED, "It could not be assessed: %s", a->connected ? "this scan has no result" : "it can't be reached");
    return;
  }
  memset(sb, 0, sizeof(sb));
  memset(sa, 0, sizeof(sa));
  c->lost = b->state >= SCANNED && a->state == INCONCLUSIVE;
  c->recovered = a->state == ASSESSED && (b->state == NO_RESULT || (b->state == INCONCLUSIVE && b->section));
  c->partial = a->state == INCONCLUSIVE;
  for (const struct json *f = json_first(json_member(a->section, "findings")); f; f = json_next(f))
    c->partial |= same(text_of(f, "id"), "incomplete");

  if (c->lost)
    note(c, REGRESSED, "It could not be assessed: the scan was inconclusive");
  else if (a->state == INCONCLUSIVE && b->connected && !a->connected)
    note(c, REGRESSED, "It no longer answers");
  else if (a->section == NULL && b->section != NULL)
    note(c, b->state == ASSESSED ? REGRESSED : CHANGED, "Post-quantum readiness could not be assessed: it was not tested this time (the verdict was %s)", verdict_of(b));
  else if (c->recovered && a->rank >= RANK_KEX_READY)
    note(c, IMPROVED, "It could not be assessed before. The verdict is now %s", verdict_of(a));
  else if (c->recovered)
    note(c, REGRESSED, "The verdict is %s. It could not be assessed before, so this may be worse", verdict_of(a));
  else if (b->state == NO_RESULT)
    note(c, a->state == SCANNED ? IMPROVED : CHANGED, "It gave no result before, and now answers%s", a->state == SCANNED ? "" : ", but the scan was inconclusive");
  else if (a->section != NULL && b->section == NULL)
    note(c, CHANGED, "Post-quantum readiness was not tested before. The verdict is now %s", verdict_of(a));
  else if (a->state == ASSESSED && b->state == ASSESSED)
    compare_verdicts(c);

  if (a->proto == TLS) {
    /* Both kinds of scan list the post-quantum groups, but they rate the classical ones differently. */
    const int basic = (a->section == NULL) != (b->section == NULL);
    compare_versions(c);
    compare_checks(c);
    tls_groups(b, basic, &sb[0]);
    tls_groups(a, basic, &sa[0]);
    compare_sets(c, &sb[0], &sa[0], "Key exchange groups", "accepted");
    if (!basic) {
      tls_ciphers(b, &sb[1]);
      tls_ciphers(a, &sa[1]);
      compare_sets(c, &sb[1], &sa[1], "Cipher suites", "accepted");
      tls_certificates(b, &sb[2]);
      tls_certificates(a, &sa[2]);
      compare_sets(c, &sb[2], &sa[2], "Certificates", "served");
    }
  } else if (a->proto == SSH) {
    ssh_list(b, "key_exchange", pqc_ssh_kex_kind_id, &sb[0]);
    ssh_list(a, "key_exchange", pqc_ssh_kex_kind_id, &sa[0]);
    compare_sets(c, &sb[0], &sa[0], "SSH key exchange methods", "accepted");
    ssh_list(b, "host_keys", pqc_ssh_host_key_kind_id, &sb[1]);
    ssh_list(a, "host_keys", pqc_ssh_host_key_kind_id, &sa[1]);
    compare_sets(c, &sb[1], &sa[1], "SSH host keys", "offered");
    ssh_list(b, "ciphers", NULL, &sb[2]);
    ssh_list(a, "ciphers", NULL, &sa[2]);
    compare_sets(c, &sb[2], &sa[2], "SSH ciphers", "accepted");
    ssh_list(b, "macs", NULL, &sb[3]);
    ssh_list(a, "macs", NULL, &sa[3]);
    compare_sets(c, &sb[3], &sa[3], "SSH MACs", "accepted");
    compare_ssh_proofs(c);
  } else if (a->proto == IKE)
    compare_ike(c);

  if (a->section != NULL && (b->section != NULL || b->state == NO_RESULT)) {
    compare_findings(c);
    compare_guidance(c);
  }
}

/* ---- All hosts ---- */

struct pair {
  const struct host *b, *a; /* One may be NULL. */
};

static int by_position(const void *pa, const void *pb) {
  const struct pair *x = pa, *y = pb;
  if ((x->a == NULL) != (y->a == NULL))
    return x->a == NULL ? 1 : -1;
  const struct host *hx = x->a ? x->a : x->b, *hy = y->a ? y->a : y->b;
  if (hx->index != hy->index)
    return hx->index < hy->index ? -1 : 1;
  return (x->b ? (int)x->b->proto : -1) - (y->b ? (int)y->b->proto : -1);
}

/*
 * Matches the results for one host, port and SNI name.
 *
 * If the earlier scan has the same host more than once, its best result
 * counts.  Each result of this scan is compared with that one, so a host that
 * is listed twice can't hide a failure behind a success.
 *
 * A result without a protocol, because the host couldn't be reached, stands
 * for every protocol that the earlier scan has and this one lacks: an SSH
 * server that is down must not show up as "removed".
 */
static size_t match(const struct host *b, size_t nb, const struct host *a, size_t na, struct pair *out) {
  const struct host *before[N_PROTOS + 1] = {NULL}, *unknown = NULL, *any = NULL;
  int found[N_PROTOS + 1] = {0};
  size_t n = 0, start;

  for (size_t i = 0; i < nb; i++) {
    before[b[i].proto] = better(before[b[i].proto], &b[i]);
    any = better(any, &b[i]);
  }
  for (size_t i = 0; i < na; i++) {
    found[a[i].proto] = 1;
    if (a[i].proto == UNKNOWN) {
      unknown = unknown ? unknown : &a[i];
      continue;
    }
    out[n].a = &a[i];
    out[n++].b = before[a[i].proto] ? before[a[i].proto] : before[UNKNOWN];
  }
  start = n;
  for (int p = 0; p < N_PROTOS; p++)
    if (before[p] != NULL && !found[p]) {
      out[n].a = unknown;
      out[n++].b = before[p];
    }
  if (n == start && unknown != NULL) {
    out[n].a = unknown;
    out[n++].b = any;
  } else if (n == 0 && any != NULL) {
    out[n].a = NULL;
    out[n++].b = any;
  }
  return n;
}

struct json *baseline_compare(const struct json *before, const struct json *after) {
  size_t nb, na, n = 0, i = 0, k = 0;
  long regressions = 0, improvements = 0, unchanged = 0;
  struct host *b = read_hosts(before, &nb, 0), *a = read_hosts(after, &na, 1);
  struct pair *pairs = allocate(nb + na + 1, sizeof(*pairs));
  struct json *result = json_new_object(), *hosts;

  while (i < nb || k < na) {
    int order = i == nb ? 1 : k == na ? -1 : compare_endpoints(&b[i], &a[k]);
    const struct host *key = order <= 0 ? &b[i] : &a[k];
    size_t end_b = i, end_a = k;
    while (end_b < nb && compare_endpoints(&b[end_b], key) == 0)
      end_b++;
    while (end_a < na && compare_endpoints(&a[end_a], key) == 0)
      end_a++;
    n += match(b + i, end_b - i, a + k, end_a - k, pairs + n);
    i = end_b;
    k = end_a;
  }
  if (n > 0)
    qsort(pairs, n, sizeof(*pairs), by_position); /* In the order of the scan, then what it lacks. */

  json_add_int(result, "regressions", 0); /* These come first in the output. */
  json_add_int(result, "improvements", 0);
  json_add_int(result, "unchanged", 0);
  hosts = json_add_array(result, "hosts");
  for (i = 0; i < n; i++) {
    const struct pair *p = &pairs[i];
    const struct host *h = p->a ? p->a : p->b;
    enum proto proto = p->a && p->a->proto != UNKNOWN ? p->a->proto : p->b ? p->b->proto : UNKNOWN;
    struct comparison c;
    const char *change;

    if (h == NULL)
      continue; /* match() never leaves both out. */
    memset(&c, 0, sizeof(c));
    c.b = p->b;
    c.a = p->a;
    /* Neither scan reached it, but newer versions still say what it should have been. */
    for (size_t i = 0; i < COUNT(proto_ids) && proto == UNKNOWN; i++)
      if (text_of(h->node, "protocol") != NULL && strcmp(text_of(h->node, "protocol"), proto_ids[i]) == 0)
        proto = (enum proto)i;
    struct json *item = json_add_object(hosts, NULL);
    json_add_string(item, "host", h->name);
    json_add_int(item, "port", h->port);
    json_add_string(item, "protocol", proto_ids[proto == UNKNOWN ? TLS : proto]);
    json_add_string(item, "change", NULL);
    json_add_string(item, "before", verdict_of(p->b));
    json_add_string(item, "after", verdict_of(p->a));
    struct json *details = json_add_array(item, "details");
    if (p->b == NULL) {
      const char *verdict = verdict_of(p->a);
      change = "added";
      if (verdict)
        note(&c, CHANGED, "Not in the earlier scan (SNI name %.255s). The verdict is %s", h->sni, verdict);
      else
        note(&c, CHANGED, "Not in the earlier scan (SNI name %.255s)%s", h->sni, p->a->state == NO_RESULT ? ". It could not be assessed" : "");
    } else if (p->a == NULL) {
      change = "removed";
      note(&c, CHANGED, "Not in this scan (SNI name %.255s)", h->sni);
    } else {
      compare_host(&c);
      change = c.n[REGRESSED] ? "regressed" : c.n[IMPROVED] ? "improved" : c.n[CHANGED] ? "changed" : "unchanged";
      regressions += c.n[REGRESSED] > 0;
      improvements += c.n[REGRESSED] == 0 && c.n[IMPROVED] > 0;
      unchanged += c.n[REGRESSED] + c.n[IMPROVED] + c.n[CHANGED] == 0;
    }
    json_add_string(item, "change", change);
    write_details(&c, details);
  }
  json_add_int(result, "regressions", regressions);
  json_add_int(result, "improvements", improvements);
  json_add_int(result, "unchanged", unchanged);
  free(pairs);
  free(b);
  free(a);
  return result;
}

/* ---- For people ---- */

void baseline_print(FILE *f, const struct json *comparison, int colour) {
  static const struct {
    const char *change, *title, *colour;
  } groups[] = {
    {"regressed", "Regressed", "\033[31m"}, {"improved", "Improved", "\033[32m"}, {"changed", "Changed", "\033[33m"},
    {"added", "Added", "\033[33m"}, {"removed", "Removed", "\033[33m"}, {"unchanged", "Unchanged", ""},
  };
  static const char *const marks[] = {"-", "+", "~"};
  const char *reset = colour ? "\033[0m" : "";
  const struct json *hosts = json_member(comparison, "hosts");
  unsigned long n[COUNT(groups)] = {0};

  for (const struct json *h = json_first(hosts); h; h = json_next(h))
    for (size_t i = 0; i < COUNT(groups); i++)
      n[i] += same(text_of(h, "change"), groups[i].change);
  fprintf(f, "Compared with the earlier scan:");
  for (size_t i = 0; i < COUNT(groups); i++)
    if (i == 0 || n[i] > 0)
      fprintf(f, "%s %s%lu %s%s", i ? "," : "", colour && n[i] > 0 ? groups[i].colour : "", n[i], groups[i].change, colour && n[i] > 0 ? reset : "");
  fputc('\n', f);

  for (size_t i = 0; i + 1 < COUNT(groups); i++) { /* The unchanged ones are only counted. */
    if (n[i] == 0)
      continue;
    fprintf(f, "\n%s%s:%s\n", colour ? groups[i].colour : "", groups[i].title, reset);
    for (const struct json *h = json_first(hosts); h; h = json_next(h)) {
      const char *name = text_of(h, "host"), *protocol = text_of(h, "protocol"), *was = text_of(h, "before"), *is = text_of(h, "after");
      if (!same(text_of(h, "change"), groups[i].change))
        continue;
      const int v6 = name && strchr(name, ':') != NULL && name[0] != '[';
      fputs(v6 ? "  [" : "  ", f);
      json_write_text(f, name);
      fprintf(f, "%s:%ld (", v6 ? "]" : "", json_int(json_member(h, "port"), 0));
      json_write_text(f, protocol);
      fputc(')', f);
      if (was || is) {
        fputs("  ", f);
        json_write_text(f, was ? was : "no verdict");
        fputs(" -> ", f);
        json_write_text(f, is ? is : "no verdict");
      }
      fputc('\n', f);
      for (const struct json *d = json_first(json_member(h, "details")); d; d = json_next(d)) {
        size_t k = 0;
        while (k < CHANGED && !same(text_of(d, "kind"), kind_ids[k]))
          k++;
        fprintf(f, "    %s%s%s ", colour ? groups[k].colour : "", marks[k], reset);
        json_write_text(f, text_of(d, "text"));
        fputc('\n', f);
      }
    }
  }
}
