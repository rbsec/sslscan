/* Unit tests for the fleet summary in summary.c.  Run with `make check`. */
#include "../summary.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../json.h"

static int failures;

#define EXPECT(cond) do { if (!(cond)) { printf("test_summary.c:%d: FAILED: %s\n", __LINE__, #cond); failures++; } } while (0)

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

static struct json *build(const char *text) {
  struct json *results = parse(text), *s = summary_build(results);
  json_free(results); /* The summary must not point into them. */
  return s;
}

static long num(const struct json *object, const char *key) {
  return json_int(json_member(object, key), -1);
}

static const char *str(const struct json *object, const char *key) {
  const char *s = json_string(json_member(object, key));
  return s ? s : "(null)";
}

static const struct json *nth(const struct json *list, int n) {
  const struct json *i = json_first(list);
  while (i && n-- > 0)
    i = json_next(i);
  return i;
}

static const char *print(const struct json *s, int colour) {
  static char out[8192];
  FILE *f = tmpfile();
  if (f == NULL)
    exit(1);
  summary_print(f, s, colour);
  if (fseek(f, 0, SEEK_SET) != 0)
    exit(1);
  out[fread(out, 1, sizeof(out) - 1, f)] = '\0';
  fclose(f);
  return out;
}

#define H(name, rest) "{'host': '" name "', 'port': 443, 'connected': " rest "}"
#define TLS(verdict) "true, 'protocols': {}, 'pqc': {'verdict': '" verdict "', 'findings': []}"

static void check_sums(const struct json *s) {
  long verdicts = 0;
  for (const struct json *v = json_first(json_member(s, "verdicts")); v; v = json_next(v))
    verdicts += json_int(v, -1000);
  EXPECT(verdicts == num(s, "assessed"));
  EXPECT(num(s, "assessed") + num(s, "unreachable") <= num(s, "hosts"));
}

static void test_counts(void) {
  struct json *s = build("[" H("a", TLS("not-ready")) "," H("b", TLS("action-required")) "," H("c", TLS("key-exchange-ready")) "," H("d", TLS("post-quantum")) ","
                         H("e", TLS("inconclusive")) "," H("f", "false") "," H("g", "true, 'protocols': {}") "," H("h", "true, 'ssh': {'verdict': 'key-exchange-ready'}") ","
                         H("i", "true, 'ike': {'verdict': 'not-ready'}") "," H("j", "false, 'ike': {'verdict': 'inconclusive'}") "," H("k", "true") "]");
  const struct json *v = json_member(s, "verdicts"), *p = json_member(s, "protocols");
  EXPECT(num(s, "hosts") == 11 && num(s, "unreachable") == 1 && num(s, "assessed") == 8);
  EXPECT(num(v, "not-ready") == 2 && num(v, "action-required") == 1 && num(v, "key-exchange-ready") == 2 && num(v, "post-quantum") == 1 && num(v, "inconclusive") == 2);
  EXPECT(num(p, "tls") == 6 && num(p, "ssh") == 1 && num(p, "ike") == 2);
  EXPECT(json_is_empty(json_member(s, "top_fixes")) && json_member(s, "top_fixes") != NULL);
  check_sums(s);
  const char *out = print(s, 0);
  EXPECT(strstr(out, "4 of 11 hosts have post-quantum key exchange\n") == out);
  EXPECT(strstr(out, "     2  inconclusive") != NULL && strstr(out, "     1  unreachable") != NULL && strstr(out, "     2  not assessed") != NULL);
  EXPECT(strstr(out, "Fix first") == NULL && strchr(out, '\033') == NULL);
  EXPECT(strstr(print(s, 1), "\033[31m     2\033[0m  not-ready") != NULL);
  json_free(s);

  /* A verdict only counts if it is known and the host answered. */
  s = build("[" H("a", TLS("ready")) "," H("b", "true, 'pqc': null") "," H("c", "true, 'ssh': {'verdict': 1}") "," H("d", "false, 'pqc': {'verdict': 'post-quantum'}") "]");
  EXPECT(num(json_member(s, "verdicts"), "inconclusive") == 4 && num(s, "assessed") == 4);
  check_sums(s);
  EXPECT(strstr(print(s, 0), "0 of 4 hosts have") != NULL);
  json_free(s);

  s = build("[" H("a", TLS("post-quantum")) "]");
  EXPECT(strstr(print(s, 0), "1 of 1 host has post-quantum key exchange\n") != NULL);
  json_free(s);
  s = build("[]");
  EXPECT(num(s, "hosts") == 0 && strcmp(print(s, 0), "No hosts were scanned.\n") == 0);
  json_free(s);
}

#define F(id, severity, action) "{'id': '" id "', 'severity': '" severity "', 'text': 't', 'action': " action "}"
#define WITH(list) "true, 'pqc': {'verdict': 'action-required', 'findings': [" list "]}"

static void test_fixes(void) {
  struct json *s = build("["
    H("a", WITH(F("leaf-key", "warn", "'w'") "," F("p256-ca", "warn", "'soft'") "," F("p256-ca", "warn", "'soft'") "," F("tls13", "pass", "null") "," F("tls12", "info", "'i'"))) ","
    H("b", WITH(F("leaf-key", "warn", "'w'") "," F("p256-ca", "fail", "'hard'") "," F("p256-ca", "warn", "'soft'"))) ","
    H("c", WITH(F("leaf-key", "warn", "'w'") "," F("zz-new", "fail", "null") "," F("weak-groups", "warn", "7"))) ","
    H("::1", "true, 'ssh': {'verdict': 'not-ready', 'findings': [" F("ssh-pq-key-exchange", "fail", "'s'") "]}") "]");
  const struct json *fixes = json_member(s, "top_fixes"), *f;
  static const char *const ids[] = {"p256-ca", "ssh-pq-key-exchange", "zz-new", "leaf-key", "weak-groups"};
  for (int i = 0; i < 5; i++)
    EXPECT(strcmp(str(nth(fixes, i), "id"), ids[i]) == 0);
  EXPECT(nth(fixes, 5) == NULL);
  /* Hosts are counted, not findings, and the worst severity gives the action and the first examples. */
  f = nth(fixes, 0);
  EXPECT(num(f, "hosts") == 2 && strcmp(str(f, "severity"), "fail") == 0 && strcmp(str(f, "action"), "hard") == 0);
  EXPECT(strcmp(str(f, "title"), "P-256 CA key (Chrome, 15 March 2027)") == 0);
  EXPECT(strcmp(json_string(nth(json_member(f, "examples"), 0)), "b:443") == 0 && strcmp(json_string(nth(json_member(f, "examples"), 1)), "a:443") == 0);
  EXPECT(nth(json_member(f, "examples"), 2) == NULL);
  EXPECT(strcmp(json_string(json_first(json_member(nth(fixes, 1), "examples"))), "[::1]:443") == 0);
  f = nth(fixes, 2); /* An id without a title, and no action. */
  EXPECT(strcmp(str(f, "title"), "zz-new") == 0 && json_member(f, "action") != NULL && strcmp(str(f, "action"), "(null)") == 0);
  EXPECT(num(nth(fixes, 3), "hosts") == 3 && strcmp(str(nth(fixes, 3), "severity"), "warn") == 0);
  const char *out = print(s, 0);
  EXPECT(strstr(out, "  1. [FAIL] P-256 CA key (Chrome, 15 March 2027) - 2 hosts\n     -> hard\n     b:443, a:443\n") != NULL);
  EXPECT(strstr(out, "  3. [FAIL] zz-new - 1 host\n     c:443\n") != NULL);
  json_free(s);
}

/* At most 10 fixes and 5 examples, in an order that doesn't depend on that of the hosts. */
static void test_limits(void) {
  char *texts[2];
  for (int reverse = 0; reverse < 2; reverse++) {
    struct json *results = json_new_array();
    for (int i = 0; i < 12; i++) {
      struct json *h = json_add_object(results, NULL);
      json_add_format(h, "host", "h%d", i);
      json_add_int(h, "port", 1);
      json_add_bool(h, "connected", 1);
      struct json *pqc = json_add_object(h, "pqc");
      json_add_string(pqc, "verdict", "action-required");
      for (int k = 0; k < 12; k++) {
        struct json *f = json_add_item(pqc, "findings");
        json_add_format(f, "id", "id-%02d", reverse ? 11 - k : k);
        json_add_string(f, "severity", "warn");
      }
    }
    struct json *s = summary_build(results);
    const struct json *fixes = json_member(s, "top_fixes");
    EXPECT(nth(fixes, 9) != NULL && nth(fixes, 10) == NULL && strcmp(str(nth(fixes, 9), "id"), "id-09") == 0);
    EXPECT(nth(json_member(nth(fixes, 0), "examples"), 4) != NULL && nth(json_member(nth(fixes, 0), "examples"), 5) == NULL);
    const char *out = print(s, 0);
    EXPECT(strstr(out, "h0:1, h1:1, h2:1, h3:1, h4:1 and 7 more\n") != NULL);
    texts[reverse] = malloc(strlen(out) + 1);
    if (texts[reverse] == NULL)
      exit(1);
    strcpy(texts[reverse], out);
    json_free(s);
    json_free(results);
  }
  EXPECT(strcmp(texts[0], texts[1]) == 0);
  free(texts[0]);
  free(texts[1]);
}

static void test_malformed(void) {
  static const char *const texts[] = {
    "{}", "1", "'x'", "null", "[1, 'x', null, [], {}, {'host': 1, 'port': 'x', 'connected': 'true'}]",
    "[{'connected': true, 'pqc': {'verdict': [], 'findings': {'a': 1}}}]", "[{'connected': true, 'ssh': {'findings': [1, {'id': 2, 'severity': 'fail'}, {'id': 'x', 'severity': 'fail'}]}}]",
    "[{'connected': 1, 'ike': [], 'ssh': 2, 'pqc': true}]"};
  for (size_t i = 0; i < sizeof(texts) / sizeof(texts[0]); i++) {
    struct json *s = build(texts[i]);
    check_sums(s);
    print(s, 1);
    json_free(s);
  }
  struct json *s = summary_build(NULL);
  EXPECT(num(s, "hosts") == 0);
  json_free(s);
  EXPECT(strcmp(print(NULL, 0), "No hosts were scanned.\n") == 0);

  /* Nothing from a server or a file reaches the terminal raw. */
  s = build("[{'host': 'x\\u001b[2J', 'port': 1, 'connected': true, 'pqc': {'findings': [{'id': '\\u001b]0;t\\u0007', 'severity': 'fail', 'action': 'a\\nb'}]}}]");
  const char *out = print(s, 0);
  EXPECT(strchr(out, '\033') == NULL && strchr(out, '\a') == NULL && strstr(out, "x\\u001b[2J:1") != NULL && strstr(out, "a\\nb") != NULL);
  json_free(s);
  /* It can also be made of anything. */
  s = parse("{'hosts': 3, 'verdicts': 1, 'top_fixes': [1, {'title': 2, 'examples': [3, 'a']}, {'hosts': 'x'}]}");
  EXPECT(strstr(print(s, 0), "0 of 3 hosts") != NULL);
  json_free(s);
}

static void test_size(void) {
  struct json *results = json_new_array();
  for (int i = 0; i < 20000; i++) {
    struct json *h = json_add_object(results, NULL);
    json_add_format(h, "host", "h%d", i);
    json_add_int(h, "port", 443);
    json_add_bool(h, "connected", 1);
    struct json *ssh = json_add_object(h, "ssh");
    json_add_string(ssh, "verdict", "not-ready");
    for (int k = 0; k < 3; k++) {
      struct json *f = json_add_item(ssh, "findings");
      json_add_format(f, "id", k ? "common-%d" : "own-%d", k ? k : i);
      json_add_string(f, "severity", "fail");
    }
  }
  clock_t start = clock();
  struct json *s = summary_build(results);
  double seconds = (double)(clock() - start) / CLOCKS_PER_SEC;
  EXPECT(seconds < 10);
  EXPECT(num(nth(json_member(s, "top_fixes"), 0), "hosts") == 20000 && num(s, "hosts") == 20000);
  EXPECT(strcmp(str(nth(json_member(s, "top_fixes"), 2), "id"), "own-0") == 0);
  json_free(s);
  json_free(results);
}

int main(void) {
  test_counts();
  test_fixes();
  test_limits();
  test_malformed();
  test_size();
  if (failures == 0)
    printf("test_summary: all tests passed\n");
  return failures != 0;
}
