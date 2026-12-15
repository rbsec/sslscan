/* Unit tests for the JSON writer in json.c.  Run with `make check`. */
#include "../json.h"

#include <stdlib.h>
#include <string.h>

static int failures;

static void check(int line, const struct json *node, const char *want) {
  char got[1024] = "";
  FILE *f = tmpfile();
  if (f == NULL)
    exit(1);
  json_write(f, node, 0);
  rewind(f);
  got[fread(got, 1, sizeof(got) - 1, f)] = '\0';
  fclose(f);
  if (strcmp(got, want) != 0) {
    printf("test_json.c:%d: FAILED\n  got  %s\n  want %s\n", line, got, want);
    failures++;
  }
}
#define CHECK(node, want) check(__LINE__, node, want)

static void check_text(int line, const char *text, size_t len, const char *want) {
  struct json *a = json_new_array();
  char wrapped[256];
  json_add_text(a, NULL, text, len);
  snprintf(wrapped, sizeof(wrapped), "[\n  \"%s\"\n]", want);
  check(line, a, wrapped);
  json_free(a);
}
#define CHECK_TEXT(text, want) check_text(__LINE__, text, sizeof(text) - 1, want)

#define EXPECT(cond) do { if (!(cond)) { printf("test_json.c:%d: FAILED: %s\n", __LINE__, #cond); failures++; } } while (0)

static void test_reading(void) {
  struct json *o = json_new_object();
  json_add_string(o, "s", "text");
  json_add_int(o, "n", 7);
  json_add_bool(o, "t", 1);
  json_add_bool(o, "f", 0);
  json_add_string(o, "null", NULL);
  struct json *a = json_add_array(o, "a");
  json_add_int(a, NULL, 1);
  json_add_int(a, NULL, 2);

  EXPECT(strcmp(json_string(json_member(o, "s")), "text") == 0);
  EXPECT(json_int(json_member(o, "n"), -1) == 7);
  EXPECT(json_int(json_member(o, "s"), -1) == -1);
  EXPECT(json_true(json_member(o, "t")) && !json_true(json_member(o, "f")) && !json_true(json_member(o, "n")));
  EXPECT(json_string(json_member(o, "null")) == NULL);
  EXPECT(json_string(json_member(o, "n")) == NULL);
  EXPECT(json_member(o, "missing") == NULL);
  EXPECT(json_member(a, "s") == NULL); /* Arrays have no members. */
  EXPECT(json_member(NULL, "s") == NULL && json_first(NULL) == NULL && json_next(NULL) == NULL && json_key(NULL) == NULL);
  EXPECT(json_first(json_member(o, "s")) == NULL);

  /* Items are only ever added to arrays, never to an object or a string under the same key. */
  json_add_object(o, "obj");
  EXPECT(json_get_array(o, "obj") == NULL && json_get_array(o, "s") == NULL);
  EXPECT(json_add_item(o, "obj") == NULL && json_add_item(o, "s") == NULL);

  long sum = 0;
  int count = 0;
  for (const struct json *n = json_first(json_member(o, "a")); n; n = json_next(n))
    sum += json_int(n, 0), count++;
  EXPECT(sum == 3 && count == 2);
  EXPECT(strcmp(json_key(json_first(o)), "s") == 0);
  json_free(o);
}

/* Parses text and writes it out again. */
static void test_parse(const char *text, size_t len, const char *want) {
  char err[128] = "", got[4096] = "";
  struct json *node = json_parse(text, len, err, sizeof(err));
  if (want == NULL) {
    EXPECT(node == NULL && err[0] != '\0');
  } else if (node == NULL) {
    fprintf(stderr, "not parsed: %s: %s\n", text, err);
    failures++;
  } else {
    FILE *f = tmpfile();
    json_write(f, node, 0);
    rewind(f);
    got[fread(got, 1, sizeof(got) - 1, f)] = '\0';
    fclose(f);
    if (strcmp(got, want) != 0) {
      fprintf(stderr, "parsed %s: got %s, want %s\n", text, got, want);
      failures++;
    }
  }
  json_free(node);
}
#define GOOD(text, want) test_parse(text, sizeof(text) - 1, want)
#define BAD(text) test_parse(text, sizeof(text) - 1, NULL)

static void test_parsing(void) {
  GOOD(" {\"a\" : [1,-2 , 0], \"b\":{}, \"c\":null,\"d\":true,\"e\":false}\n",
       "{\n  \"a\": [\n    1,\n    -2,\n    0\n  ],\n  \"b\": {},\n  \"c\": null,\n  \"d\": true,\n  \"e\": false\n}");
  GOOD("\"\\\"\\\\\\/\\n\\u0041\\u00e9\\ud83d\\udd12\"", "\"\\\"\\\\/\\nA\xc3\xa9\xf0\x9f\x94\x92\"");
  GOOD("\"a\\u0000b\"", "\"a\\u0000b\"");
  GOOD("[]", "[]");
  GOOD("-0", "0");
  BAD(""); BAD(" "); BAD("{"); BAD("["); BAD("[1,]"); BAD("{\"a\":1,}"); BAD("{\"a\"}"); BAD("{a:1}"); BAD("[1 2]"); BAD("[1]]");
  BAD("01"); BAD("-"); BAD("1.5"); BAD("1e3"); BAD("99999999999999999999999"); BAD("+1"); BAD("nul"); BAD("truex");
  BAD("\"a"); BAD("\"a\\\""); BAD("\"\\x\""); BAD("\"\\u12\""); BAD("\"\\ud800\""); BAD("\"\\udc00\""); BAD("\"\\ud800\\u0041\"");
  BAD("\"a\nb\""); BAD("\"\xff\""); BAD("\"\xc3\""); BAD("{\"a\":1,\"a\":2}"); BAD("{\"a\\u0000\":1}"); BAD("1\0");

  /* The limits. */
  char deep[2 * JSON_MAX_DEPTH + 3];
  for (int extra = 0; extra < 2; extra++) {
    int n = JSON_MAX_DEPTH + extra;
    char err[128];
    memset(deep, '[', (size_t)n);
    memset(deep + n, ']', (size_t)n);
    struct json *node = json_parse(deep, 2 * (size_t)n, err, sizeof(err));
    EXPECT((node != NULL) == !extra);
    json_free(node);
  }
  struct json *o = json_new_object();
  for (int i = 0; i <= JSON_MAX_MEMBERS; i++) {
    char key[16], err[128];
    snprintf(key, sizeof(key), "k%d", i);
    json_add_int(o, key, i);
    if (i < JSON_MAX_MEMBERS - 1)
      continue;
    FILE *f = tmpfile();
    json_write(f, o, 0);
    rewind(f);
    struct json *node = json_read(f, err, sizeof(err));
    fclose(f);
    EXPECT((node != NULL) == (i < JSON_MAX_MEMBERS));
    json_free(node);
  }
  json_free(o);

  struct json *list = json_new_array();
  json_append(list, json_new_object());
  json_append(list, json_new_array());
  json_append(list, NULL);
  json_append(NULL, json_new_object());
  CHECK(list, "[\n  {},\n  []\n]");
  json_free(list);
}

int main(void) {
  test_reading();
  test_parsing();
  struct json *o = json_new_object();
  CHECK(o, "{}");
  json_add_int(o, "n", -5);
  json_add_bool(o, "b", 4);
  json_add_string(o, "s", NULL);
  json_add_array(o, "a");
  CHECK(o, "{\n  \"n\": -5,\n  \"b\": true,\n  \"s\": null,\n  \"a\": []\n}");

  /* A second value for a key replaces the first, whatever its type. */
  json_add_int(json_add_item(o, "a"), "x", 1);
  json_add_int(json_add_item(o, "a"), "x", 2);
  json_add_format(o, "s", "%s-%d", "v", 7);
  json_add_bool(o, "n", 0);
  CHECK(o, "{\n  \"n\": false,\n  \"b\": true,\n  \"s\": \"v-7\",\n  \"a\": [\n    {\n      \"x\": 1\n    },\n    {\n      \"x\": 2\n    }\n  ]\n}");
  json_add_int(o, "a", 1);
  json_add_int(o, "s", 1);
  CHECK(o, "{\n  \"n\": false,\n  \"b\": true,\n  \"s\": 1,\n  \"a\": 1\n}");
  json_free(o);

  /* Without a parent nothing happens. */
  json_add_string(json_add_item(NULL, "a"), "k", "v");
  json_add_format(NULL, "k", "%d", 1);

  CHECK_TEXT("a\"b\\c/\n\t", "a\\\"b\\\\c/\\n\\u0009");
  CHECK_TEXT("nul\0\x1b[31m\x7f", "nul\\u0000\\u001b[31m\\u007f");
  CHECK_TEXT("\xc3\xa9 \xe2\x82\xac \xf0\x9f\x94\x92", "\xc3\xa9 \xe2\x82\xac \xf0\x9f\x94\x92");
  CHECK_TEXT("\xc2\x9b", "\\u009b");                             /* A terminal control character. */
  CHECK_TEXT("\xe9t\xe9", "\\ufffdt\\ufffd");                      /* Latin-1. */
  CHECK_TEXT("\xe2\x82", "\\ufffd\\ufffd");                        /* Cut short. */
  CHECK_TEXT("\xc0\xaf", "\\ufffd\\ufffd");                        /* Overlong. */
  CHECK_TEXT("\xed\xa0\x80", "\\ufffd\\ufffd\\ufffd");             /* Surrogate. */
  CHECK_TEXT("\xf4\x90\x80\x80", "\\ufffd\\ufffd\\ufffd\\ufffd");  /* Above U+10FFFF. */
  CHECK_TEXT("\xff", "\\ufffd");
  CHECK_TEXT("a\xe2\x80\xae" "b", "a\\u202eb");                         /* Right-to-left override. */
  CHECK_TEXT("\xe2\x80\x8b\xe2\x80\xa8\xe2\x81\xa6\xef\xbb\xbf", "\\u200b\\u2028\\u2066\\ufeff"); /* Invisible. */

  if (failures == 0)
    printf("test_json: all tests passed\n");
  return failures != 0;
}
