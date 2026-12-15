/*
 * Writes the HTML report for a sample document, for the same with hostile text
 * and wrong types everywhere, and for many hosts.  tests/check_report.py then
 * checks the pages.  Run with `make check`.
 *
 * Usage: test_report <sample.json> <directory for the pages>
 */
#include "../json.h"
#include "../report.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static int failures, pages;
static const char *directory;
#define EXPECT(cond) do { if (!(cond)) { printf("test_report.c:%d: FAILED: %s\n", __LINE__, #cond); failures++; } } while (0)

static const char *const PAYLOADS[] = {
  "\"><script>alert(1)</script>",
  "\xe2\x80\xaegpj.exe \xe2\x80\x8b\xc2\xad\xef\xbb\xbf\xf3\xa0\x81\x81", /* Right-to-left override and invisible characters. */
  "\xff\xfe\xc0\xbc\xed\xa0\x80 \xf0\x9f\x98",                               /* Invalid UTF-8, also overlong, a surrogate and cut short. */
  "\x1b[31m\x07\x01\r\n\t\x7f\xc2\x9b",
  "' onmouseover='alert(1)",
  "\" onmouseover=\"alert(1)",
  "</style></title></details></pre><script>alert(1)</script>",
  "<img src=x onerror=alert(1)>",
  "--><!--",
  "<![CDATA[ ]]> <?x ?> <!x>",
  "&lt;script&gt; &#60; &amp",
  "javascript:alert(1)",
  "data:text/html,<script>alert(1)</script>",
  "https://example.com/\" onclick=\"alert(1)",
  "https://example.com@evil.example/",
  "%s%n%ld",
  "",
};

/* Text with these keys chooses what is shown, so one round leaves them alone to reach the rest. */
static int chooses(const char *key) {
  static const char *const keys[] = {"verdict", "severity", "kind", "change", "protocol", "status", "met", "result", "before", "after", "kex"};
  for (size_t i = 0; key != NULL && i < COUNT(keys); i++)
    if (strcmp(key, keys[i]) == 0)
      return 1;
  return 0;
}

#define NOWHERE -1L
#define EVERY_VALUE -2L
#define TYPES 6
struct change {
  const char *text; /* Replaces every string, if not NULL. */
  int keep_choices;
  long position;    /* The node to replace with one of another type, NOWHERE, or EVERY_VALUE that isn't a container. */
  int type;
  long seen;        /* The nodes passed so far. */
};

static void add_type(struct json *parent, const char *key, int type) {
  switch (type) {
    case 0: json_add_string(parent, key, NULL); break;
    case 1: json_add_int(parent, key, LONG_MIN); break;
    case 2: json_add_bool(parent, key, 1); break;
    case 3: json_add_string(parent, key, "<b>text"); break;
    case 4: json_add_string(json_add_array(parent, key), NULL, "<b>item"); break;
    default: json_add_int(json_add_object(parent, key), "<b>key", 1); break;
  }
}

/* Adds a changed copy of 'node' to 'parent'.  Empty containers and false become null, which is no loss here. */
static void copy(struct json *parent, const char *key, const struct json *node, struct change *c) {
  const struct json *child = json_first(node);
  const char *s = json_string(node);

  if (c->position == c->seen++) {
    add_type(parent, key, c->type);
    return;
  }
  if (child != NULL) {
    struct json *to = json_key(child) != NULL ? json_add_object(parent, key) : json_add_array(parent, key);
    for (int n = 0; child != NULL; child = json_next(child), n++) {
      char hostile[256];
      const char *k = json_key(child);
      /* The names of protocols and profiles are shown too. */
      if (c->text != NULL && key != NULL && (strcmp(key, "protocols") == 0 || strcmp(key, "profiles") == 0)) {
        snprintf(hostile, sizeof(hostile), "%d%s", n, c->text);
        k = hostile;
      }
      copy(to, k, child, c);
    }
  } else if (c->position == EVERY_VALUE)
    add_type(parent, key, c->type);
  else if (s != NULL)
    json_add_string(parent, key, c->text != NULL && !(c->keep_choices && chooses(key)) ? c->text : s);
  else if (json_int(node, 0) == json_int(node, 1))
    json_add_int(parent, key, json_int(node, 0));
  else if (json_true(node))
    json_add_bool(parent, key, 1);
  else
    json_add_string(parent, key, NULL);
}

/* Returns an object whose member "doc" is the changed copy. */
static struct json *changed(const struct json *doc, struct change c) {
  struct json *holder = json_new_object();
  copy(holder, "doc", doc, &c);
  return holder;
}

static void write_doc(FILE *f, const struct json *doc, const char *version, const char *timestamp) {
  report_write_html(f, json_member(doc, "results"), json_member(doc, "summary"), json_member(doc, "comparison"), version, timestamp);
  EXPECT(!ferror(f));
}

/* Writes a page for check_report.py, and returns its text, which is valid until the next call. */
static const char *page(const char *name, const struct json *doc, const char *version, const char *timestamp) {
  static char *text;
  char path[1024];
  snprintf(path, sizeof(path), "%s/%s.html", directory, name);
  FILE *f = fopen(path, "w+b");
  if (f == NULL) {
    perror(path);
    exit(1);
  }
  write_doc(f, doc, version, timestamp);
  long end = ftell(f);
  size_t size = end > 0 ? (size_t)end : 0;
  free(text);
  text = calloc(1, size + 1);
  rewind(f);
  if (size == 0 || text == NULL || fread(text, 1, size, f) != size)
    exit(1);
  fclose(f);
  pages++;
  return text;
}

static int count(const char *text, const char *what) {
  int n = 0;
  for (const char *p = text; (p = strstr(p, what)) != NULL; p++)
    n++;
  return n;
}

static struct json *read_sample(const char *path) {
  char err[128] = "could not be opened";
  FILE *f = fopen(path, "rb");
  struct json *doc = f != NULL ? json_read(f, err, sizeof(err)) : NULL;
  if (f != NULL)
    fclose(f);
  if (doc == NULL) {
    fprintf(stderr, "%s: %s\n", path, err);
    exit(1);
  }
  return doc;
}

static void test_sample(const struct json *doc) {
  static const char *const wanted[] = {
    "5 of 14 hosts have post-quantum key exchange", "15 December 2026, 13:18 UTC", ">Unreachable</span>", "[2001:db8::17]", "Regressed (1)",
    "Curve25519 + ML-KEM-768", ">Vulnerable to Heartbleed</td>", ">Not known</td><td data-label=\"Verdict\"><span class=\"v unreachable\">", "Overdue by 12 days", "&lt;/dev/null",
    "<a rel=\"noopener noreferrer\" href=\"https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslopensslconfcmd\">"};
  const char *html = page("sample", doc, "2.2.4", "2026-12-15T13:18:07Z");
  int hosts = 0;

  for (size_t i = 0; i < COUNT(wanted); i++)
    if (strstr(html, wanted[i]) == NULL) {
      printf("FAILED: the sample has no %s\n", wanted[i]);
      failures++;
    }
  for (const struct json *h = json_first(json_member(doc, "results")); h != NULL; h = json_next(h))
    hosts++;
  EXPECT(count(html, "<section class=\"host\"") == hosts && count(html, "href=\"#host-") == hosts);
}

static void test_hostile(const struct json *doc) {
  for (size_t i = 0; i < COUNT(PAYLOADS); i++)
    for (int keep = 0; keep < 2; keep++) {
      char name[64];
      struct json *hostile = changed(doc, (struct change){PAYLOADS[i], keep, NOWHERE, 0, 0});
      snprintf(name, sizeof(name), "hostile-%zu-%d", i, keep);
      const char *html = page(name, json_member(hostile, "doc"), PAYLOADS[i], PAYLOADS[i]);
      EXPECT(strstr(html, "<script") == NULL && strstr(html, "<img") == NULL);
      if (i == 0)
        EXPECT(count(html, "&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;") > 100);
      if (i == 1)
        EXPECT(strstr(html, "\\u202egpj.exe \\u200b\\u00ad\\ufeff\\u{e0041}") != NULL);
      json_free(hostile);
    }
}

static void test_types(const struct json *doc) {
  struct change all = {NULL, 0, NOWHERE, 0, 0};
  struct json *same = json_new_object();
  copy(same, "doc", doc, &all); /* Counts the nodes. */
  json_free(same);

  FILE *scratch = tmpfile();
  if (scratch == NULL)
    exit(1);
  for (int type = 0; type < TYPES; type++) {
    char name[64];
    struct json *wrong = changed(doc, (struct change){NULL, 0, EVERY_VALUE, type, 0});
    snprintf(name, sizeof(name), "types-%d", type);
    page(name, json_member(wrong, "doc"), "2.2.4", "not a time");
    json_free(wrong);
    for (long i = 0; i < all.seen; i++) {
      wrong = changed(doc, (struct change){NULL, 0, i, type, 0});
      if (i < 4 || (i + type) % 97 == 0) { /* Python would take minutes to check all of them. */
        snprintf(name, sizeof(name), "type-%d-%ld", type, i);
        page(name, json_member(wrong, "doc"), "2.2.4", "2026-99-15T13:18:07Z");
      } else {
        rewind(scratch);
        write_doc(scratch, json_member(wrong, "doc"), "2.2.4", "2026-12-15T13:18:07Z");
      }
      json_free(wrong);
    }
  }
  fclose(scratch);
}

/* Only a plain https:// address becomes a link. */
static void test_links(void) {
  static const struct {
    const char *source;
    int link;
  } cases[] = {
    {"https://csrc.nist.gov/pubs/ir/8547/ipd", 1}, {"https://nginx.org", 1}, {"https://a.example/x?y=1&z=2#s", 1},
    {"http://nginx.org/", 0}, {"HTTPS://nginx.org/", 0}, {" https://nginx.org/", 0}, {"https://", 0}, {"https:///x", 0},
    {"https://localhost/", 0}, {"https://-a.b/", 0}, {"https://a.b./", 0}, {"https://u@a.b/", 0}, {"https://a.b:1/", 0}, {"https://a.b\\c", 0},
    {"https://a.b?x", 0}, {"https://a.b/x y", 0}, {"https://a.b/\"x", 0}, {"https://a.b/'x", 0}, {"https://a.b/<x", 0},
    {"https://a.b/\xe2\x80\xae", 0}, {"//a.b/", 0}, {"javascript:alert(1)//https://a.b/", 0}, {"RFC 10024", 0}};
  for (size_t i = 0; i < COUNT(cases); i++) {
    char name[32];
    struct json *doc = json_new_object(), *host = json_add_item(doc, "results");
    json_add_string(json_add_item(json_add_object(host, "pqc"), "findings"), "source", cases[i].source);
    snprintf(name, sizeof(name), "link-%zu", i);
    if (count(page(name, doc, "1", NULL), "<a rel=") != cases[i].link) {
      printf("FAILED: wrong link for %s\n", cases[i].source);
      failures++;
    }
    json_free(doc);
  }
}

static void test_empty(void) {
  struct json *doc = json_new_object();
  EXPECT(strstr(page("nothing", NULL, NULL, NULL), "No hosts were scanned") != NULL);
  json_add_array(doc, "results");
  json_add_object(doc, "summary");
  json_add_object(doc, "comparison");
  EXPECT(strstr(page("empty", doc, "1", "2026-12-15T13:18:07Z"), "There are no results") != NULL);
  json_free(doc);

  /* The headline for one host. */
  doc = json_new_object();
  json_add_string(json_add_item(doc, "results"), "host", "down.example.com");
  struct json *summary = json_add_object(doc, "summary");
  json_add_int(summary, "hosts", 1);
  json_add_int(summary, "unreachable", 1);
  EXPECT(strstr(page("down", doc, "1", NULL), "The host could not be reached") != NULL);
  json_add_int(summary, "unreachable", 0);
  json_add_int(json_add_object(summary, "verdicts"), "post-quantum", 1);
  EXPECT(strstr(page("one", doc, "1", NULL), "The host has post-quantum key exchange") != NULL);
  json_free(doc);
}

static void test_many(const struct json *sample, int hosts) {
  struct json *doc = json_new_object(), *results = json_add_array(doc, "results");
  const struct json *from = NULL;

  for (int i = 0; i < hosts; i++) {
    struct change none = {NULL, 0, NOWHERE, 0, 0};
    from = json_next(from) ? json_next(from) : json_first(json_member(sample, "results"));
    copy(results, NULL, from, &none);
  }
  struct json *summary = json_add_object(doc, "summary"), *verdicts = json_add_object(summary, "verdicts");
  json_add_int(summary, "hosts", hosts);
  json_add_int(verdicts, "not-ready", hosts - 1);
  json_add_int(verdicts, "post-quantum", 1);
  struct json *changes = json_add_array(json_add_object(doc, "comparison"), "hosts");
  for (int i = 0; i < hosts; i++)
    json_add_string(json_add_object(changes, NULL), "change", "added");

  clock_t start = clock();
  const char *html = page("many", doc, "1", "2026-12-15T13:18:07Z");
  printf("test_report: %d hosts: %.1f MB in %.1f s\n", hosts, (double)strlen(html) / 1e6, (double)(clock() - start) / CLOCKS_PER_SEC);
  EXPECT(strstr(html, "1 of 5000 hosts has post-quantum key exchange") != NULL);
  json_free(doc);
}

int main(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: test_report <sample.json> <directory>\n");
    return 1;
  }
  directory = argv[2];
  struct json *doc = read_sample(argv[1]);
  test_sample(doc);
  test_hostile(doc);
  test_types(doc);
  test_links();
  test_empty();
  test_many(doc, 5000);
  json_free(doc);
  printf("test_report: %s, %d pages\n", failures ? "FAILED" : "ok", pages);
  return failures != 0;
}
