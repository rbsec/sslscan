/* The summary of many hosts.  See summary.h. */
#include "summary.h"

#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "pqc.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define MAX_FIXES 10
#define MAX_EXAMPLES 5

static void *allocate(size_t n, size_t size) {
  void *p = calloc(n ? n : 1, size);
  if (p == NULL) {
    fprintf(stderr, "Out of memory.\n");
    abort();
  }
  return p;
}

static int same(const char *a, const char *b) {
  return a != NULL && b != NULL && strcmp(a, b) == 0;
}

static const char *text_of(const struct json *object, const char *key) {
  return json_string(json_member(object, key));
}

/* The results of a host are in one of these, by protocol. */
static const struct {
  const char *section, *protocol;
} sections[] = {{"pqc", "tls"}, {"ssh", "ssh"}, {"ike", "ike"}};

/* One fail or warn finding of one host. */
struct problem {
  const char *id, *action;
  int fail;
  size_t host;
};

static size_t read_problems(const struct json *section, size_t host, struct problem *out) {
  size_t n = 0;
  for (const struct json *f = json_first(json_member(section, "findings")); f; f = json_next(f)) {
    const char *id = text_of(f, "id"), *severity = text_of(f, "severity");
    int fail = same(severity, "fail");
    if (id == NULL || (!fail && !same(severity, "warn")))
      continue;
    if (out != NULL)
      out[n] = (struct problem){id, text_of(f, "action"), fail, host};
    n++;
  }
  return n;
}

/* The same id together, then the hosts where it is a fail, in the order of the scan. */
static int by_id(const void *pa, const void *pb) {
  const struct problem *a = pa, *b = pb;
  int c = strcmp(a->id, b->id);
  if (c == 0)
    c = b->fail - a->fail;
  if (c == 0)
    c = (a->host > b->host) - (a->host < b->host);
  return c;
}

static int by_host(const void *pa, const void *pb) {
  const size_t *a = pa, *b = pb;
  return (*a > *b) - (*a < *b);
}

struct fix {
  const struct problem *first; /* The first of them in the sorted list, so with the worst severity. */
  size_t n;                    /* How many there are in that list. */
  size_t hosts;
};

static int by_urgency(const void *pa, const void *pb) {
  const struct fix *a = pa, *b = pb;
  if (a->first->fail != b->first->fail)
    return b->first->fail - a->first->fail;
  if (a->hosts != b->hosts)
    return a->hosts > b->hosts ? -1 : 1;
  return strcmp(a->first->id, b->first->id);
}

static void add_examples(struct json *item, const struct fix *fix, const struct json *const *hosts) {
  struct json *list = json_add_array(item, "examples");
  size_t used[MAX_EXAMPLES], n = 0;

  for (size_t i = 0; i < fix->n && n < MAX_EXAMPLES; i++) {
    const struct json *h = hosts[fix->first[i].host];
    const char *name = text_of(h, "host");
    size_t k = 0;
    while (k < n && used[k] != fix->first[i].host)
      k++;
    if (k < n)
      continue; /* The host has this finding more than once. */
    used[n++] = fix->first[i].host;
    if (name == NULL)
      name = "unknown";
    const int v6 = strchr(name, ':') != NULL && name[0] != '[';
    json_add_format(list, NULL, "%s%s%s:%ld", v6 ? "[" : "", name, v6 ? "]" : "", json_int(json_member(h, "port"), 0));
  }
}

static void add_fixes(struct json *list, struct problem *problems, size_t n, const struct json *const *hosts) {
  struct fix *fixes = allocate(n, sizeof(*fixes));
  size_t *of = allocate(n, sizeof(*of)), n_fixes = 0;

  if (n > 0)
    qsort(problems, n, sizeof(*problems), by_id);
  for (size_t i = 0; i < n;) {
    struct fix *fix = &fixes[n_fixes++];
    fix->first = &problems[i];
    for (; i < n && strcmp(problems[i].id, fix->first->id) == 0; i++)
      of[fix->n++] = problems[i].host;
    /* A host can have it both as a fail and as a warn, which are apart in the list. */
    qsort(of, fix->n, sizeof(*of), by_host);
    for (size_t k = 0; k < fix->n; k++)
      fix->hosts += k == 0 || of[k] != of[k - 1];
  }
  if (n_fixes > 0)
    qsort(fixes, n_fixes, sizeof(*fixes), by_urgency);

  for (size_t i = 0; i < n_fixes && i < MAX_FIXES; i++) {
    const char *title = pqc_finding_title(fixes[i].first->id);
    struct json *item = json_add_object(list, NULL);
    json_add_string(item, "id", fixes[i].first->id);
    json_add_string(item, "severity", fixes[i].first->fail ? "fail" : "warn");
    json_add_string(item, "title", title ? title : fixes[i].first->id);
    json_add_string(item, "action", fixes[i].first->action);
    json_add_int(item, "hosts", (long)fixes[i].hosts);
    add_examples(item, &fixes[i], hosts);
  }
  free(fixes);
  free(of);
}

/* The verdicts in the order of summary.h. */
static const enum pqc_verdict verdicts[] = {PQC_NOT_READY, PQC_ACTION_REQUIRED, PQC_KEX_READY, PQC_FULL, PQC_INCONCLUSIVE};

/*
 * Every host is counted once: hosts = unreachable + assessed + those with only
 * a normal scan, and the verdicts add up to assessed.  An IKEv2 responder that
 * doesn't answer has an "inconclusive" result, as UDP can't tell why, so it is
 * counted there and not as unreachable.
 */
struct json *summary_build(const struct json *results) {
  long n_verdicts[COUNT(verdicts)] = {0}, n_protocols[COUNT(sections)] = {0}, unreachable = 0, assessed = 0;
  size_t n_hosts = 0, n_problems = 0, i = 0;

  for (const struct json *h = json_first(results); h; h = json_next(h), n_hosts++)
    for (size_t s = 0; s < COUNT(sections); s++)
      n_problems += read_problems(json_member(h, sections[s].section), 0, NULL);
  const struct json **hosts = allocate(n_hosts, sizeof(*hosts));
  struct problem *problems = allocate(n_problems, sizeof(*problems));

  n_problems = 0;
  for (const struct json *h = json_first(results); h; h = json_next(h), i++) {
    const int connected = json_true(json_member(h, "connected"));
    size_t protocol = COUNT(sections);
    hosts[i] = h;
    for (size_t s = COUNT(sections); s-- > 0;) {
      const struct json *section = json_member(h, sections[s].section);
      if (section == NULL)
        continue;
      protocol = s;
      n_problems += read_problems(section, i, problems + n_problems);
    }
    if (protocol < COUNT(sections)) {
      const char *verdict = text_of(json_member(h, sections[protocol].section), "verdict");
      size_t v = 0;
      /* A verdict that can't be read, or of a host that never answered, must not count as a good one. */
      while (v < COUNT(verdicts) - 1 && !(connected && same(verdict, pqc_verdict_id(verdicts[v]))))
        v++;
      n_verdicts[v]++;
      assessed++;
    } else if (!connected)
      unreachable++;
    else if (json_member(h, "protocols") != NULL)
      protocol = 0; /* A normal scan. */
    for (size_t s = 0; s < COUNT(sections) && protocol == COUNT(sections); s++)
      if (same(text_of(h, "protocol"), sections[s].protocol))
        protocol = s;
    if (protocol < COUNT(sections))
      n_protocols[protocol]++;
  }

  struct json *summary = json_new_object();
  json_add_int(summary, "hosts", (long)n_hosts);
  json_add_int(summary, "unreachable", unreachable);
  json_add_int(summary, "assessed", assessed);
  struct json *object = json_add_object(summary, "verdicts");
  for (i = 0; i < COUNT(verdicts); i++)
    json_add_int(object, pqc_verdict_id(verdicts[i]), n_verdicts[i]);
  object = json_add_object(summary, "protocols");
  for (i = 0; i < COUNT(sections); i++)
    json_add_int(object, sections[i].protocol, n_protocols[i]);
  add_fixes(json_add_array(summary, "top_fixes"), problems, n_problems, hosts);
  free(problems);
  free(hosts);
  return summary;
}

static const char *hosts_word(long n) {
  return n == 1 ? "host" : "hosts";
}

static void print_count(FILE *f, const char *label, long n, const char *colour, const char *reset) {
  if (n > 0)
    fprintf(f, "  %s%6ld%s  %s\n", colour, n, reset, label);
}

void summary_print(FILE *f, const struct json *summary, int colour) {
  const char *red = colour ? "\033[31m" : "", *yellow = colour ? "\033[33m" : "", *green = colour ? "\033[32m" : "", *reset = colour ? "\033[0m" : "";
  const struct json *v = json_member(summary, "verdicts");
  long hosts = json_int(json_member(summary, "hosts"), 0), unreachable = json_int(json_member(summary, "unreachable"), 0);
  long assessed = json_int(json_member(summary, "assessed"), 0);
  long n[COUNT(verdicts)];

  for (size_t i = 0; i < COUNT(verdicts); i++)
    n[i] = json_int(json_member(v, pqc_verdict_id(verdicts[i])), 0);
  if (hosts == 0) {
    fprintf(f, "No hosts were scanned.\n");
    return;
  }
  /* The total includes the hosts that gave no result, so it can't look better than what is known. */
  const long ready = n[1] + n[2] + n[3], other = hosts - assessed - unreachable;
  fprintf(f, "%ld of %ld %s %s post-quantum key exchange\n", ready, hosts, hosts_word(hosts), hosts == 1 ? "has" : "have");
  print_count(f, "post-quantum: key exchange and certificates or host keys", n[3], green, reset);
  print_count(f, "key-exchange-ready: nothing urgent left", n[2], green, reset);
  print_count(f, "action-required: key exchange works, but something needs fixing now", n[1], yellow, reset);
  print_count(f, "not-ready: traffic recorded today could be decrypted later", n[0], red, reset);
  print_count(f, "inconclusive: not enough could be checked", n[4], yellow, reset);
  print_count(f, "unreachable: nothing is known", unreachable, yellow, reset);
  print_count(f, "not assessed for post-quantum readiness", other, yellow, reset);

  const struct json *fix = json_first(json_member(summary, "top_fixes"));
  if (fix != NULL)
    fprintf(f, "\nFix first:\n");
  for (int i = 1; fix != NULL; fix = json_next(fix), i++) {
    const int fail = same(text_of(fix, "severity"), "fail");
    const char *action = text_of(fix, "action");
    long affected = json_int(json_member(fix, "hosts"), 0), shown = 0;
    fprintf(f, "%3d. %s[%s]%s ", i, fail ? red : yellow, fail ? "FAIL" : "WARN", reset);
    json_write_text(f, text_of(fix, "title"));
    fprintf(f, " - %ld %s\n", affected, hosts_word(affected));
    if (action != NULL) {
      fputs("     -> ", f);
      json_write_text(f, action);
      fputc('\n', f);
    }
    fputs("     ", f);
    for (const struct json *e = json_first(json_member(fix, "examples")); e; e = json_next(e), shown++) {
      fputs(shown ? ", " : "", f);
      json_write_text(f, json_string(e));
    }
    if (affected > shown)
      fprintf(f, " and %ld more", affected - shown);
    fputc('\n', f);
  }
}
