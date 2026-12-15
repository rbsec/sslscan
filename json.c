#include "json.h"

#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

enum json_type { JSON_OBJECT, JSON_ARRAY, JSON_STRING, JSON_INT, JSON_BOOL, JSON_NULL };

struct json {
  enum json_type type;
  char *key;
  char *text;
  size_t len;
  long number;
  struct json *first, *last, *next;
};

static void *allocate(size_t size) {
  void *p = calloc(1, size);
  if (p == NULL) {
    fprintf(stderr, "Out of memory.\n");
    abort();
  }
  return p;
}

static char *copy(const char *s, size_t len) {
  char *p = allocate(len + 1);
  memcpy(p, s, len);
  return p;
}

static struct json *new_node(enum json_type type) {
  struct json *node = allocate(sizeof(*node));
  node->type = type;
  return node;
}

/* Frees what a node holds, but not the node. */
static void clear(struct json *node) {
  struct json *child = node->first;
  while (child != NULL) {
    struct json *next = child->next;
    json_free(child);
    child = next;
  }
  free(node->text);
  node->text = NULL;
  node->len = 0;
  node->first = node->last = NULL;
}

static struct json *find(const struct json *parent, const char *key) {
  for (struct json *child = parent->first; child != NULL; child = child->next)
    if (child->key != NULL && strcmp(child->key, key) == 0)
      return child;
  return NULL;
}

static struct json *add(struct json *parent, const char *key, enum json_type type) {
  struct json *node;

  if (parent == NULL)
    return NULL;
  if (parent->type == JSON_OBJECT && (node = find(parent, key)) != NULL) {
    clear(node);
    node->type = type;
    return node;
  }
  node = new_node(type);
  if (parent->type == JSON_OBJECT)
    node->key = copy(key, strlen(key));
  if (parent->last != NULL)
    parent->last->next = node;
  else
    parent->first = node;
  parent->last = node;
  return node;
}

struct json *json_new_object(void) {
  return new_node(JSON_OBJECT);
}

struct json *json_new_array(void) {
  return new_node(JSON_ARRAY);
}

void json_free(struct json *node) {
  if (node == NULL)
    return;
  clear(node);
  free(node->key);
  free(node);
}

struct json *json_add_object(struct json *parent, const char *key) {
  return add(parent, key, JSON_OBJECT);
}

struct json *json_add_array(struct json *parent, const char *key) {
  return add(parent, key, JSON_ARRAY);
}

void json_add_text(struct json *parent, const char *key, const char *value, size_t len) {
  struct json *node = add(parent, key, JSON_STRING);
  if (node != NULL) {
    node->text = copy(value, len);
    node->len = len;
  }
}

void json_add_string(struct json *parent, const char *key, const char *value) {
  if (value == NULL)
    add(parent, key, JSON_NULL);
  else
    json_add_text(parent, key, value, strlen(value));
}

void json_add_format(struct json *parent, const char *key, const char *format, ...) {
  char buf[2048];
  va_list args;

  if (parent == NULL)
    return;
  va_start(args, format);
  vsnprintf(buf, sizeof(buf), format, args);
  va_end(args);
  json_add_string(parent, key, buf);
}

void json_add_int(struct json *parent, const char *key, long value) {
  struct json *node = add(parent, key, JSON_INT);
  if (node != NULL)
    node->number = value;
}

void json_add_bool(struct json *parent, const char *key, int value) {
  struct json *node = add(parent, key, JSON_BOOL);
  if (node != NULL)
    node->number = value != 0;
}

struct json *json_get_array(struct json *parent, const char *key) {
  if (parent == NULL)
    return NULL;
  struct json *node = find(parent, key);
  if (node == NULL)
    return json_add_array(parent, key);
  return node->type == JSON_ARRAY ? node : NULL; /* Never add items to an object or a string. */
}

struct json *json_add_item(struct json *parent, const char *key) {
  return json_add_object(json_get_array(parent, key), NULL);
}

int json_is_empty(const struct json *node) {
  return node == NULL || node->first == NULL;
}

/* Returns the length of the valid UTF-8 character at s and stores its code point, or returns 0. */
static size_t decode_utf8(const unsigned char *s, size_t len, unsigned long *code) {
  static const unsigned long smallest[] = {0, 0, 0x80, 0x800, 0x10000};
  size_t n = s[0] < 0x80 ? 1 : (s[0] & 0xe0) == 0xc0 ? 2 : (s[0] & 0xf0) == 0xe0 ? 3 : (s[0] & 0xf8) == 0xf0 ? 4 : 0;

  if (n == 0 || n > len)
    return 0;
  *code = n == 1 ? s[0] : s[0] & (0xff >> (n + 1));
  for (size_t i = 1; i < n; i++) {
    if ((s[i] & 0xc0) != 0x80)
      return 0;
    *code = *code << 6 | (s[i] & 0x3f);
  }
  if (*code < smallest[n] || *code > 0x10ffff || (*code >= 0xd800 && *code <= 0xdfff))
    return 0;
  return n;
}

/* Control characters are escaped, so the output is also safe to show on a terminal.  Invalid UTF-8 becomes U+FFFD. */
static void write_escaped(FILE *f, const char *text, size_t len) {
  const unsigned char *s = (const unsigned char *)text;

  for (size_t i = 0; i < len;) {
    unsigned long code = 0;
    size_t n = decode_utf8(s + i, len - i, &code);
    if (n == 0) {
      fputs("\\ufffd", f);
      i++;
      continue;
    }
    if (code == '"' || code == '\\')
      fprintf(f, "\\%c", (int)code);
    else if (code == '\n')
      fputs("\\n", f);
    else if (code < 0x20 || (code >= 0x7f && code < 0xa0) || (code >= 0x200b && code <= 0x200f) || (code >= 0x2028 && code <= 0x202e) ||
             (code >= 0x2066 && code <= 0x2069) || code == 0xfeff)
      fprintf(f, "\\u%04lx", code); /* Also invisible and direction-changing characters, which can disguise text. */
    else
      fwrite(s + i, 1, n, f);
    i += n;
  }
}

static void write_string(FILE *f, const char *text, size_t len) {
  fputc('"', f);
  write_escaped(f, text, len);
  fputc('"', f);
}

void json_write_text(FILE *f, const char *text) {
  if (text != NULL)
    write_escaped(f, text, strlen(text));
}

void json_write(FILE *f, const struct json *node, int depth) {
  switch (node->type) {
    case JSON_STRING: write_string(f, node->text, node->len); return;
    case JSON_INT: fprintf(f, "%ld", node->number); return;
    case JSON_BOOL: fputs(node->number ? "true" : "false", f); return;
    case JSON_NULL: fputs("null", f); return;
    default: break;
  }

  const char *brackets = node->type == JSON_OBJECT ? "{}" : "[]";
  fputc(brackets[0], f);
  for (const struct json *child = node->first; child != NULL; child = child->next) {
    fprintf(f, "\n%*s", 2 * (depth + 1), "");
    if (node->type == JSON_OBJECT) {
      write_string(f, child->key, strlen(child->key));
      fputs(": ", f);
    }
    json_write(f, child, depth + 1);
    if (child->next != NULL)
      fputc(',', f);
  }
  if (node->first != NULL)
    fprintf(f, "\n%*s", 2 * depth, "");
  fputc(brackets[1], f);
}

const struct json *json_member(const struct json *object, const char *key) {
  if (object == NULL || object->type != JSON_OBJECT || key == NULL)
    return NULL;
  for (const struct json *n = object->first; n; n = n->next)
    if (n->key != NULL && strcmp(n->key, key) == 0)
      return n;
  return NULL;
}

const struct json *json_first(const struct json *container) {
  return container != NULL && (container->type == JSON_OBJECT || container->type == JSON_ARRAY) ? container->first : NULL;
}

const struct json *json_next(const struct json *node) {
  return node ? node->next : NULL;
}

const char *json_key(const struct json *node) {
  return node ? node->key : NULL;
}

const char *json_string(const struct json *node) {
  return node != NULL && node->type == JSON_STRING ? node->text : NULL;
}

long json_int(const struct json *node, long otherwise) {
  return node != NULL && node->type == JSON_INT ? node->number : otherwise;
}

int json_true(const struct json *node) {
  return node != NULL && node->type == JSON_BOOL && node->number != 0;
}

void json_append(struct json *array, struct json *node) {
  if (node == NULL)
    return;
  if (array == NULL || array->type != JSON_ARRAY) {
    json_free(node);
    return;
  }
  if (array->last != NULL)
    array->last->next = node;
  else
    array->first = node;
  array->last = node;
}

struct parser {
  const unsigned char *s;
  size_t len, pos;
  const char *error;
};

static int parse_fail(struct parser *p, const char *why) {
  if (p->error == NULL)
    p->error = why;
  return 0;
}

/* The next byte, or -1 at the end. */
static int peek(const struct parser *p) {
  return p->pos < p->len ? p->s[p->pos] : -1;
}

static void skip_space(struct parser *p) {
  for (int c = peek(p); c == ' ' || c == '\t' || c == '\n' || c == '\r'; c = peek(p))
    p->pos++;
}

static int parse_hex4(struct parser *p, unsigned long *out) {
  *out = 0;
  for (int i = 0; i < 4; i++) {
    int c = peek(p);
    int digit = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
    if (digit < 0)
      return parse_fail(p, "invalid \\u escape");
    *out = *out << 4 | (unsigned long)digit;
    p->pos++;
  }
  return 1;
}

static size_t encode_utf8(unsigned long code, char *out) {
  if (code < 0x80) {
    out[0] = (char)code;
    return 1;
  }
  if (code < 0x800) {
    out[0] = (char)(0xc0 | code >> 6);
    out[1] = (char)(0x80 | (code & 0x3f));
    return 2;
  }
  if (code < 0x10000) {
    out[0] = (char)(0xe0 | code >> 12);
    out[1] = (char)(0x80 | (code >> 6 & 0x3f));
    out[2] = (char)(0x80 | (code & 0x3f));
    return 3;
  }
  out[0] = (char)(0xf0 | code >> 18);
  out[1] = (char)(0x80 | (code >> 12 & 0x3f));
  out[2] = (char)(0x80 | (code >> 6 & 0x3f));
  out[3] = (char)(0x80 | (code & 0x3f));
  return 4;
}

/* Reads the escape after a backslash into out, which has room for 4 bytes.  Returns the bytes written, or 0. */
static size_t parse_escape(struct parser *p, char *out) {
  static const char from[] = "\"\\/bfnrt", to[] = "\"\\/\b\f\n\r\t";
  int c = peek(p);
  const char *simple = c > 0 ? strchr(from, c) : NULL;
  unsigned long code, low;

  if (simple != NULL) {
    out[0] = to[simple - from];
    p->pos++;
    return 1;
  }
  if (c != 'u')
    return (size_t)parse_fail(p, "invalid escape");
  p->pos++;
  if (!parse_hex4(p, &code))
    return 0;
  if (code >= 0xdc00 && code <= 0xdfff)
    return (size_t)parse_fail(p, "unpaired surrogate");
  if (code >= 0xd800 && code <= 0xdbff) {
    if (p->len - p->pos < 2 || p->s[p->pos] != '\\' || p->s[p->pos + 1] != 'u')
      return (size_t)parse_fail(p, "unpaired surrogate");
    p->pos += 2;
    if (!parse_hex4(p, &low))
      return 0;
    if (low < 0xdc00 || low > 0xdfff)
      return (size_t)parse_fail(p, "unpaired surrogate");
    code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
  }
  return encode_utf8(code, out);
}

/* Returns the decoded string, which the caller frees, or NULL. */
static char *parse_text(struct parser *p, size_t *out_len) {
  size_t end, n = 0;
  char *out;

  if (peek(p) != '"') {
    parse_fail(p, "expected a string");
    return NULL;
  }
  p->pos++;
  /* Decoding never makes a string longer, so its length in the document is enough. */
  for (end = p->pos; end < p->len && p->s[end] != '"'; end++)
    if (p->s[end] == '\\')
      end++;
  if (end >= p->len) {
    parse_fail(p, "unterminated string");
    return NULL;
  }
  out = allocate(end - p->pos + 1);
  while (p->pos < end) {
    unsigned long code;
    size_t used;
    if (p->s[p->pos] == '\\') {
      p->pos++;
      if ((used = parse_escape(p, out + n)) == 0)
        break;
      n += used;
      continue;
    }
    if (p->s[p->pos] < 0x20) {
      parse_fail(p, "control character in a string");
      break;
    }
    if ((used = decode_utf8(p->s + p->pos, end - p->pos, &code)) == 0) {
      parse_fail(p, "invalid UTF-8");
      break;
    }
    memcpy(out + n, p->s + p->pos, used);
    n += used;
    p->pos += used;
  }
  if (p->error != NULL) {
    free(out);
    return NULL;
  }
  p->pos = end + 1;
  *out_len = n;
  return out;
}

static int parse_number(struct parser *p, struct json *node) {
  char buf[32];
  size_t n = 0;
  int c;

  if (peek(p) == '-') {
    buf[n++] = '-';
    p->pos++;
  }
  if ((c = peek(p)) < '0' || c > '9')
    return parse_fail(p, "unexpected character");
  size_t digits = p->pos;
  for (; (c = peek(p)) >= '0' && c <= '9'; p->pos++) {
    if (n >= sizeof(buf) - 1)
      return parse_fail(p, "number out of range");
    buf[n++] = (char)c;
  }
  if (p->s[digits] == '0' && p->pos - digits > 1)
    return parse_fail(p, "number with a leading zero");
  if (c == '.' || c == 'e' || c == 'E')
    return parse_fail(p, "only integers are supported");
  buf[n] = '\0';
  errno = 0;
  node->type = JSON_INT;
  node->number = strtol(buf, NULL, 10);
  return errno == 0 ? 1 : parse_fail(p, "number out of range");
}

static int parse_word(struct parser *p, struct json *node, const char *word, enum json_type type, long number) {
  size_t n = strlen(word);
  if (p->len - p->pos < n || memcmp(p->s + p->pos, word, n) != 0)
    return parse_fail(p, "unexpected character");
  p->pos += n;
  node->type = type;
  node->number = number;
  return 1;
}

static int parse_value(struct parser *p, struct json *node, int depth);

static int parse_container(struct parser *p, struct json *node, int depth) {
  const int object = peek(p) == '{', close = object ? '}' : ']';
  size_t members = 0;

  if (depth >= JSON_MAX_DEPTH)
    return parse_fail(p, "nested too deeply");
  node->type = object ? JSON_OBJECT : JSON_ARRAY;
  p->pos++;
  skip_space(p);
  if (peek(p) == close) {
    p->pos++;
    return 1;
  }
  for (;;) {
    char *key = NULL;
    skip_space(p);
    if (object) {
      size_t key_len;
      if (++members > JSON_MAX_MEMBERS)
        return parse_fail(p, "too many members in an object");
      if ((key = parse_text(p, &key_len)) == NULL)
        return 0;
      if (memchr(key, 0, key_len) != NULL || find(node, key) != NULL) {
        free(key);
        return parse_fail(p, "duplicate or invalid member name");
      }
      skip_space(p);
      if (peek(p) != ':') {
        free(key);
        return parse_fail(p, "expected ':'");
      }
      p->pos++;
    }
    struct json *child = new_node(JSON_NULL);
    child->key = key;
    if (node->last != NULL)
      node->last->next = child;
    else
      node->first = child;
    node->last = child;
    if (!parse_value(p, child, depth + 1))
      return 0;
    skip_space(p);
    if (peek(p) == close) {
      p->pos++;
      return 1;
    }
    if (peek(p) != ',')
      return parse_fail(p, object ? "expected ',' or '}'" : "expected ',' or ']'");
    p->pos++;
  }
}

static int parse_value(struct parser *p, struct json *node, int depth) {
  skip_space(p);
  switch (peek(p)) {
    case -1: return parse_fail(p, "unexpected end");
    case '{':
    case '[': return parse_container(p, node, depth);
    case '"':
      if ((node->text = parse_text(p, &node->len)) == NULL)
        return 0;
      node->type = JSON_STRING;
      return 1;
    case 't': return parse_word(p, node, "true", JSON_BOOL, 1);
    case 'f': return parse_word(p, node, "false", JSON_BOOL, 0);
    case 'n': return parse_word(p, node, "null", JSON_NULL, 0);
    default: return parse_number(p, node);
  }
}

struct json *json_parse(const char *text, size_t len, char *err, size_t err_len) {
  struct parser p = {(const unsigned char *)text, len, 0, NULL};
  struct json *node = new_node(JSON_NULL);

  if (parse_value(&p, node, 0)) {
    skip_space(&p);
    if (p.pos == p.len)
      return node;
    parse_fail(&p, "unexpected text after the document");
  }
  snprintf(err, err_len, "%s at byte %zu", p.error, p.pos);
  json_free(node);
  return NULL;
}

struct json *json_read(FILE *f, char *err, size_t err_len) {
  size_t size = 65536, len = 0, n;
  char *buf = allocate(size);
  struct json *node = NULL;

  while ((n = fread(buf + len, 1, size - len, f)) > 0) {
    len += n;
    if (len > JSON_MAX_FILE)
      break;
    if (len == size) {
      char *bigger = realloc(buf, size * 2);
      if (bigger == NULL) {
        free(buf);
        snprintf(err, err_len, "out of memory");
        return NULL;
      }
      buf = bigger;
      size *= 2;
    }
  }
  if (ferror(f))
    snprintf(err, err_len, "could not be read");
  else if (len > JSON_MAX_FILE)
    snprintf(err, err_len, "larger than %zu MiB", JSON_MAX_FILE >> 20);
  else
    node = json_parse(buf, len, err, err_len);
  free(buf);
  return node;
}
