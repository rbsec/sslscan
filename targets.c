/* The list of servers to scan.  See targets.h. */
#include "targets.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(_MSC_VER)
#define strcasecmp _stricmp
#else
#include <strings.h>
#endif

#define MAX_LINE 1024 /* Of a --targets file. */
#define MAX_HOST 254  /* The longest DNS name, and a NUL. */
#define MAX_DEPTH 64  /* Of XML elements. */

static void *check(void *p) {
  if (p == NULL) {
    fprintf(stderr, "ERROR: Out of memory.\n");
    abort();
  }
  return p;
}

static char *copy(const char *s) {
  size_t n = strlen(s) + 1;
  return memcpy(check(malloc(n)), s, n);
}

static struct target *add(struct target_list *list) {
  if (list->count == list->size) {
    if (list->size > SIZE_MAX / 2 / sizeof(*list->items))
      check(NULL);
    list->size = list->size ? list->size * 2 : 16;
    list->items = check(realloc(list->items, list->size * sizeof(*list->items)));
  }
  struct target *t = &list->items[list->count++];
  memset(t, 0, sizeof(*t));
  return t;
}

static void free_target(struct target *t) {
  free(t->host);
  free(t->problem);
}

void targets_free(struct target_list *list) {
  for (size_t i = 0; i < list->count; i++)
    free_target(&list->items[i]);
  free(list->items);
  memset(list, 0, sizeof(*list));
}

/* isalnum() and friends depend on the locale. */
static int is_digit(char c) {
  return c >= '0' && c <= '9';
}

static int is_alnum(char c) {
  return is_digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static int is_hex(char c) {
  return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int is_space(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int valid_ipv4(const char *s) {
  for (int part = 0; part < 4; part++) {
    int n = 0, value = 0;
    for (; is_digit(s[n]) && n < 4; n++)
      value = value * 10 + (s[n] - '0');
    if (n == 0 || n > 3 || value > 255 || (n > 1 && s[0] == '0'))
      return 0;
    s += n;
    if (part < 3 && *s++ != '.')
      return 0;
  }
  return *s == '\0';
}

/* Windows XP, which the 32-bit build still targets, has no inet_pton(). */
int targets_valid_ipv6(const char *s) {
  int groups = 0, compressed = 0;

  if (s[0] == ':' && s[1] != ':')
    return 0;
  while (*s != '\0') {
    int n = 0;
    if (s[0] == ':' && s[1] == ':') {
      if (compressed++)
        return 0;
      s += 2;
      if (*s == '\0')
        break;
    } else if (groups > 0 && *s++ != ':')
      return 0;
    while (is_hex(s[n]) && n < 5)
      n++;
    if (s[n] == '.') {
      groups += 2;
      return valid_ipv4(s) && (compressed ? groups < 8 : groups == 8);
    }
    if (n == 0 || n > 4 || ++groups > 8)
      return 0;
    s += n;
  }
  return compressed ? groups < 8 : groups == 8;
}

int targets_valid_host(const char *host) {
  size_t len = strlen(host);

  if (strchr(host, ':') != NULL)
    return targets_valid_ipv6(host);
  if (len == 0 || len >= MAX_HOST || host[0] == '-')
    return 0;
  for (size_t i = 0; i < len; i++) {
    if (!is_alnum(host[i]) && host[i] != '.' && host[i] != '-' && host[i] != '_')
      return 0;
    if (host[i] == '.' && (i == 0 || host[i - 1] == '.')) /* An empty label. */
      return 0;
  }
  return 1;
}

/* --- --targets files --- */

/* Removes a prefix, if it is there. */
static int strip(char *line, const char *prefix) {
  size_t n = strlen(prefix);
  if (strncmp(line, prefix, n) != 0)
    return 0;
  memmove(line, line + n, strlen(line + n) + 1);
  return 1;
}

/* Whether the line starts with an IPv6 address in brackets, perhaps with a zone.  Removes the brackets, and points 'port' at what follows ':', or at an empty string. */
static int bracketed(char *line, char **port) {
  char *end = strchr(line, ']');
  char *zone;

  if (line[0] != '[' || end == NULL || (end[1] != '\0' && end[1] != ':'))
    return 0;
  *end = '\0';
  zone = strchr(line, '%');
  if (zone != NULL)
    *zone = '\0';
  int valid = targets_valid_ipv6(line + 1);
  if (zone != NULL) {
    *zone = '%';
    valid = valid && zone[1] != '\0';
    for (const char *c = zone + 1; *c; c++)
      valid = valid && (is_alnum(*c) || *c == '.' || *c == '-' || *c == '_');
  }
  if (!valid) {
    *end = ']';
    return 0;
  }
  *port = end[1] == ':' ? end + 2 : end + 1;
  memmove(line, line + 1, (size_t)(end - line)); /* With the NUL; what 'port' points at stays where it is. */
  return 1;
}

static void problem(struct target_list *list, const char *before, const char *line, const char *after) {
  struct target *t = add(list);
  size_t n = strlen(before) + strlen(line) + strlen(after) + 1;
  t->problem = check(malloc(n));
  snprintf(t->problem, n, "%s%s%s", before, line, after);
}

static void add_line(char *line, const struct target_options *options, struct target_list *list) {
  enum target_protocol protocol = options->protocol;
  char *port = NULL;
  long number;

  strip(line, "https://");
  if (strip(line, "ike://")) {
    protocol = TARGET_IKE;
    if (options->starttls) {
      problem(list, "Skipping ike://", line, ": IKEv2 can't be combined with --rdp or STARTTLS.");
      return;
    }
  }
  if (strip(line, "ssh://")) {
    protocol = TARGET_SSH;
    if (options->starttls) {
      problem(list, "Skipping ssh://", line, ": SSH can't be combined with --rdp or STARTTLS.");
      return;
    }
  }
  if (!bracketed(line, &port) && (port = strchr(line, ':')) != NULL)
    *port++ = '\0';
  if (port != NULL && *port != '\0') {
    number = strtol(port, NULL, 10);
    if (number <= 0 || number > 65535) {
      problem(list, "Invalid port specified.", "", "");
      list->items[list->count - 1].fatal = 1;
      return;
    }
  } else
    number = protocol == TARGET_SSH ? 22 : protocol == TARGET_IKE ? 500 : 443;

  struct target *t = add(list);
  t->protocol = protocol;
  t->port = (int)number;
  t->host = copy(line);
}

void targets_read(FILE *f, const struct target_options *options, struct target_list *list) {
  char line[MAX_LINE];

  memset(list, 0, sizeof(*list));
  /* A last line without a line end has never been read. */
  while (fgets(line, sizeof(line), f) != NULL && !feof(f)) {
    size_t n = strlen(line);
    while (n > 0 && (line[n - 1] == '\r' || line[n - 1] == '\n' || line[n - 1] == ' '))
      line[--n] = '\0';
    if (n == 0)
      continue;
    add_line(line, options, list);
    if (list->count > 0 && list->items[list->count - 1].fatal)
      return;
  }
}

/* --- nmap: which ports to take --- */

/* What nmap calls services that start with TLS.  Any name with "https" in it counts too, such as pcsync-https on 8443. */
static const char *const tls_services[] = {
  "ssl", "tls", "imaps", "pop3s", "smtps", "submissions", "ldaps", "ldapssl", "globalcatLDAPssl", "ftps", "telnets", "ircs", "ircs-u",
  "nntps", "snews", "sip-tls", "sips", "domain-s", "amqps", "secure-mqtt", "wsmans", "docker-s", "syslog-tls", "radsec",
};

/* The same by port, for when nmap doesn't know the service. */
static const int tls_ports[] = {443, 465, 563, 636, 853, 990, 992, 993, 994, 995, 2376, 3269, 4443, 5061, 5671, 5986, 6443, 6514, 8443, 8883, 9443, 10443};

static int contains_nocase(const char *s, const char *what) {
  size_t n = strlen(what);
  for (; *s; s++) {
    size_t i = 0;
    while (i < n && s[i] != '\0' && (s[i] | 0x20) == what[i]) /* 'what' is in lower case. */
      i++;
    if (i == n)
      return 1;
  }
  return 0;
}

/* Returns an enum target_protocol, or -1 for a port sslscan can't test. */
static int choose_protocol(int udp, int port, const char *service, int tunnel) {
  if (udp)
    return port == 500 || strcmp(service, "isakmp") == 0 ? TARGET_IKE : -1;
  if (tunnel)
    return TARGET_TLS;
  if (strcmp(service, "ssh") == 0)
    return TARGET_SSH;
  if (contains_nocase(service, "https"))
    return TARGET_TLS;
  for (size_t i = 0; i < sizeof(tls_services) / sizeof(*tls_services); i++)
    if (strcasecmp(service, tls_services[i]) == 0)
      return TARGET_TLS;
  /* If nmap does name another service, such as http on port 443, it isn't TLS.  urd and igmpv3lite are old names for port 465. */
  if (service[0] == '\0' || strcmp(service, "unknown") == 0 || strcmp(service, "tcpwrapped") == 0 ||
      strcmp(service, "urd") == 0 || strcmp(service, "igmpv3lite") == 0)
    for (size_t i = 0; i < sizeof(tls_ports) / sizeof(*tls_ports); i++)
      if (port == tls_ports[i])
        return TARGET_TLS;
  return -1;
}

/* Adds one open port.  'host' is empty if there was no valid one. */
static void add_port(struct target_list *list, const struct target_options *options, const char *host, int udp, int port, const char *service, int tunnel) {
  int protocol = choose_protocol(udp, port, service, tunnel);

  if (protocol < 0 || (options->only && protocol != (int)options->protocol)) {
    list->skipped++;
    return;
  }
  if (host[0] == '\0') {
    list->invalid++;
    return;
  }
  struct target *t = add(list);
  t->protocol = protocol;
  t->port = port;
  t->host = copy(host);
}

/* A whole number from 1 to 65535, or 0. */
static int parse_port(const char *s, size_t len) {
  int port = 0;
  if (len == 0 || len > 5)
    return 0;
  for (size_t i = 0; i < len; i++) {
    if (!is_digit(s[i]))
      return 0;
    port = port * 10 + (s[i] - '0');
  }
  return port <= 65535 ? port : 0;
}

/* By protocol, port, host, then position in the file, which is also where the list keeps it: so this is a total order. */
static int compare_targets(const void *left, const void *right) {
  const struct target *a = *(const struct target *const *)left, *b = *(const struct target *const *)right;
  int order = (a->protocol > b->protocol) - (a->protocol < b->protocol);
  if (order == 0)
    order = (a->port > b->port) - (a->port < b->port);
  if (order == 0)
    order = strcasecmp(a->host, b->host);
  return order ? order : (a > b) - (a < b);
}

/* Keeps the first of equal targets, and the order of the others. */
static void remove_duplicates(struct target_list *list) {
  size_t kept = 0;
  if (list->count < 2)
    return;
  const struct target **sorted = check(malloc(list->count * sizeof(*sorted)));
  char *duplicate = check(calloc(list->count, 1));
  for (size_t i = 0; i < list->count; i++)
    sorted[i] = &list->items[i];
  qsort(sorted, list->count, sizeof(*sorted), compare_targets);
  for (size_t i = 1; i < list->count; i++)
    duplicate[sorted[i] - list->items] = sorted[i]->protocol == sorted[i - 1]->protocol && sorted[i]->port == sorted[i - 1]->port &&
                                         strcasecmp(sorted[i]->host, sorted[i - 1]->host) == 0;
  for (size_t i = 0; i < list->count; i++) {
    if (duplicate[i])
      free_target(&list->items[i]);
    else
      list->items[kept++] = list->items[i];
  }
  list->duplicates = list->count - kept;
  list->count = kept;
  free(sorted);
  free(duplicate);
}

/* --- nmap -oG ---
 *
 * Host: 192.0.2.1 (name)\tPorts: 22/open/tcp//ssh//OpenSSH 9.9/, 443/open/tcp//ssl|http///\tIgnored State: closed (998)
 */

/* Whether the text from 'at' starts with this. */
static int starts(const char *at, const char *end, const char *what) {
  size_t n = strlen(what);
  return (size_t)(end - at) >= n && memcmp(at, what, n) == 0;
}

/* Copies a field.  One that doesn't fit, or has a NUL, becomes empty. */
static void copy_field(char *out, size_t size, const char *s, size_t len) {
  if (len >= size || memchr(s, 0, len) != NULL)
    len = 0;
  memcpy(out, s, len);
  out[len] = '\0';
}

static int parse_grepable_ports(const char *s, const char *end, const char *host, const struct target_options *options, struct target_list *list) {
  for (;;) {
    /* port/state/protocol/owner/service/rpc info/version/  nmap writes a '/' inside a field as '|'.  The version may contain ", ". */
    const char *field[7];
    size_t len[7];
    char service[64];
    int tunnel = 0, port, udp;

    while (s < end && *s == ' ')
      s++;
    for (int i = 0; i < 7; i++) {
      const char *slash = memchr(s, '/', (size_t)(end - s));
      if (slash == NULL)
        return 0;
      field[i] = s;
      len[i] = (size_t)(slash - s);
      s = slash + 1;
    }
    if ((port = parse_port(field[0], len[0])) == 0)
      return 0;
    udp = len[2] == 3 && memcmp(field[2], "udp", 3) == 0;
    if (len[1] == 4 && memcmp(field[1], "open", 4) == 0 && (udp || (len[2] == 3 && memcmp(field[2], "tcp", 3) == 0))) {
      if (starts(field[4], field[4] + len[4], "ssl|")) {
        tunnel = 1;
        field[4] += 4;
        len[4] -= 4;
      }
      if (len[4] > 0 && field[4][len[4] - 1] == '?') /* nmap isn't sure. */
        len[4]--;
      copy_field(service, sizeof(service), field[4], len[4]);
      add_port(list, options, host, udp, port, service, tunnel);
    }
    while (s < end && *s == ' ')
      s++;
    if (s == end)
      return 1;
    if (*s++ != ',')
      return 0;
  }
}

static int parse_grepable(const char *s, const char *end, const struct target_options *options, struct target_list *list, char *err, size_t err_len) {
  int hosts = 0, done = 0;

  for (unsigned long number = 1; s < end; number++) {
    const char *eol = memchr(s, '\n', (size_t)(end - s));
    const char *next = eol != NULL ? eol + 1 : end;
    if (eol == NULL)
      eol = end;
    if (eol > s && eol[-1] == '\r')
      eol--;
    if (starts(s, eol, "# Nmap done") || starts(s, eol, "# Nmap run completed"))
      done = 1;
    else if (starts(s, eol, "Nmap scan report for ")) {
      snprintf(err, err_len, "this is nmap's normal output (-oN); it needs the XML (-oX) or grepable (-oG) output");
      return 0;
    } else if (starts(s, eol, "Host: ")) {
      char host[64]; /* The address.  The name after it is from reverse DNS, so it may belong to someone else. */
      const char *space;
      hosts = 1;
      done = 0;
      s += 6;
      space = memchr(s, ' ', (size_t)(eol - s));
      copy_field(host, sizeof(host), s, (size_t)((space != NULL ? space : eol) - s));
      if (!valid_ipv4(host) && !targets_valid_ipv6(host))
        host[0] = '\0';
      while ((s = memchr(s, '\t', (size_t)(eol - s))) != NULL) {
        const char *tab;
        s++;
        if (!starts(s, eol, "Ports: "))
          continue;
        tab = memchr(s, '\t', (size_t)(eol - s));
        if (!parse_grepable_ports(s + 7, tab != NULL ? tab : eol, host, options, list)) {
          if (next == end && end[-1] != '\n')
            break; /* Cut off in this line. */
          snprintf(err, err_len, "line %lu is not valid", number);
          return 0;
        }
      }
    } else if (s < eol && *s != '#') {
      snprintf(err, err_len, "line %lu is not from nmap -oG", number);
      return 0;
    }
    s = next;
  }
  list->incomplete = !done;
  if (!hosts && !done) {
    snprintf(err, err_len, "it has no results from nmap -oX or -oG");
    return 0;
  }
  return 1;
}

/* --- nmap -oX ---
 *
 * Only the elements and attributes that are needed are looked at.  There are no entities other than the standard five,
 * and a document type with declarations is an error.
 */

struct xml {
  const char *start, *at, *end;
  const char *error;
  int truncated; /* The text ends in the middle of the document. */
  int root;      /* Its first element was read. */
};

/* An element's start tag. */
struct tag {
  const char *name, *attributes;
  size_t name_len;
};

static int xml_fail(struct xml *x, const char *error) {
  if (x->error == NULL)
    x->error = error;
  return 0;
}

static int cut_off(struct xml *x) {
  x->truncated = 1;
  return 0;
}

static int is_name(const struct tag *tag, const char *name) {
  return tag->name_len == strlen(name) && memcmp(tag->name, name, tag->name_len) == 0;
}

static int name_char(char c) {
  return is_alnum(c) || c == '-' || c == '_' || c == '.' || c == ':';
}

/* Moves past the next 'what'. */
static int skip_past(struct xml *x, const char *what) {
  for (; x->at < x->end; x->at++)
    if (starts(x->at, x->end, what)) {
      x->at += strlen(what);
      return 1;
    }
  return cut_off(x);
}

static size_t read_name(struct xml *x) {
  const char *start = x->at;
  while (x->at < x->end && name_char(*x->at))
    x->at++;
  return (size_t)(x->at - start);
}

static void skip_space(struct xml *x) {
  while (x->at < x->end && is_space(*x->at))
    x->at++;
}

/* Reads one name="value".  Returns 0 at the end of the tag, or after an error. */
static int next_attribute(struct xml *x, const char **name, size_t *name_len, const char **value, size_t *value_len) {
  char quote;
  const char *before = x->at;

  skip_space(x);
  if (x->at == x->end)
    return cut_off(x);
  if (*x->at == '>' || *x->at == '/')
    return 0;
  *name = x->at;
  *name_len = read_name(x);
  if (x->at == x->end)
    return cut_off(x);
  if (*name_len == 0 || *name == before)
    return xml_fail(x, "invalid attribute");
  skip_space(x);
  if (x->at == x->end)
    return cut_off(x);
  if (*x->at++ != '=')
    return xml_fail(x, "attribute without a value");
  skip_space(x);
  if (x->at == x->end)
    return cut_off(x);
  quote = *x->at++;
  if (quote != '"' && quote != '\'')
    return xml_fail(x, "attribute value without quotes");
  *value = x->at;
  for (; x->at < x->end && *x->at != quote; x->at++)
    if (*x->at == '<')
      return xml_fail(x, "'<' in an attribute value");
  if (x->at == x->end)
    return cut_off(x);
  *value_len = (size_t)(x->at - *value);
  x->at++;
  return 1;
}

/* Decodes a value.  One that doesn't fit becomes empty.  Characters outside ASCII become '?', which nothing here accepts. */
static int decode(struct xml *x, const char *s, size_t len, char *out, size_t size) {
  static const struct { const char *name; char c; } entities[] = {{"lt;", '<'}, {"gt;", '>'}, {"amp;", '&'}, {"quot;", '"'}, {"apos;", '\''}};
  const char *end = s + len;
  size_t n = 0;

  out[0] = '\0';
  while (s < end) {
    char c = *s++;
    if (c == '&') {
      size_t i;
      for (i = 0; i < sizeof(entities) / sizeof(*entities) && !starts(s, end, entities[i].name); i++)
        ;
      if (i < sizeof(entities) / sizeof(*entities)) {
        c = entities[i].c;
        s += strlen(entities[i].name);
      } else if (s < end && *s == '#') {
        unsigned long code = 0;
        int digits = 0, hex = ++s < end && *s == 'x';
        for (s += hex; s < end && (hex ? is_hex(*s) : is_digit(*s)); s++, digits++) {
          code = code * (hex ? 16 : 10) + (unsigned long)(is_digit(*s) ? *s - '0' : (*s | 0x20) - 'a' + 10);
          if (code > 0x10ffff)
            return xml_fail(x, "invalid character reference");
        }
        if (digits == 0 || code == 0 || s == end || *s++ != ';')
          return xml_fail(x, "invalid character reference");
        c = code < 0x80 ? (char)code : '?';
      } else
        return xml_fail(x, "unknown entity");
    }
    if (c == '\0' || (unsigned char)c >= 0x80)
      c = '?';
    if (n < size)
      out[n++] = c;
  }
  if (n == size)
    n = 0;
  out[n] = '\0';
  return 1;
}

/* Gets an attribute of a start tag that was already read, so its syntax is right.  Without it, the value is empty. */
static int attribute(struct xml *x, const struct tag *tag, const char *wanted, char *out, size_t size) {
  struct xml in = *x;
  const char *name, *value;
  size_t name_len, value_len;
  int found = 0;

  in.at = tag->attributes;
  out[0] = '\0';
  while (next_attribute(&in, &name, &name_len, &value, &value_len))
    if (name_len == strlen(wanted) && memcmp(name, wanted, name_len) == 0) {
      if (found++)
        return xml_fail(x, "the same attribute twice");
      if (!decode(x, value, value_len, out, size))
        return 0;
    }
  return 1;
}

/* The host element being read. */
struct nmap_host {
  char address[64], name[MAX_HOST];
  struct nmap_port {
    int number, udp, open, tunnel;
    char service[64];
  } *ports;
  size_t n_ports, size;
};

static int start_element(struct xml *x, const struct tag *tag, const struct tag *stack, int depth, struct nmap_host *host) {
  char value[MAX_HOST], type[16];
  const struct tag *parent = depth > 0 ? &stack[depth - 1] : NULL;

  if (depth == 0)
    return is_name(tag, "nmaprun") ? 1 : xml_fail(x, "not a result of nmap");
  /* Everything needed is at a fixed place.  <hosthint> has elements with the same names, but is only a preview. */
  if (depth < 2 || !is_name(&stack[1], "host")) {
    if (depth == 1 && is_name(tag, "host")) {
      host->address[0] = host->name[0] = '\0';
      host->n_ports = 0;
    }
    return 1;
  }
  if (depth == 2 && is_name(tag, "address") && host->address[0] == '\0') {
    char address[sizeof(host->address)];
    if (!attribute(x, tag, "addr", address, sizeof(address)) || !attribute(x, tag, "addrtype", type, sizeof(type)))
      return 0;
    /* The other type is "mac". */
    if ((strcmp(type, "ipv6") == 0 && targets_valid_ipv6(address)) || (strcmp(type, "ipv4") == 0 && valid_ipv4(address)))
      snprintf(host->address, sizeof(host->address), "%s", address);
  } else if (depth == 3 && is_name(tag, "hostname") && is_name(parent, "hostnames") && host->name[0] == '\0') {
    if (!attribute(x, tag, "name", value, sizeof(value)) || !attribute(x, tag, "type", type, sizeof(type)))
      return 0;
    if (strcmp(type, "user") == 0 && targets_valid_host(value))
      snprintf(host->name, sizeof(host->name), "%s", value);
  } else if (depth == 3 && is_name(tag, "port") && is_name(parent, "ports")) {
    if (!attribute(x, tag, "portid", value, sizeof(value)) || !attribute(x, tag, "protocol", type, sizeof(type)))
      return 0;
    if (host->n_ports == host->size) {
      host->size = host->size ? host->size * 2 : 16;
      host->ports = check(realloc(host->ports, host->size * sizeof(*host->ports)));
    }
    struct nmap_port *port = &host->ports[host->n_ports++];
    memset(port, 0, sizeof(*port));
    port->udp = strcmp(type, "udp") == 0;
    if (port->udp || strcmp(type, "tcp") == 0) { /* SCTP and IP protocols have numbers too, but aren't of use. */
      if ((port->number = parse_port(value, strlen(value))) == 0)
        return xml_fail(x, "invalid port number");
    }
  } else if (depth == 4 && is_name(parent, "port") && is_name(&stack[2], "ports")) {
    struct nmap_port *port = &host->ports[host->n_ports - 1];
    if (is_name(tag, "state")) {
      if (!attribute(x, tag, "state", value, sizeof(value)))
        return 0;
      port->open = strcmp(value, "open") == 0;
    } else if (is_name(tag, "service")) {
      if (!attribute(x, tag, "name", port->service, sizeof(port->service)) || !attribute(x, tag, "tunnel", value, sizeof(value)))
        return 0;
      port->tunnel = strcmp(value, "ssl") == 0;
    }
  }
  return 1;
}

static void end_host(const struct nmap_host *host, const struct target_options *options, struct target_list *list) {
  const char *name = host->name[0] ? host->name : host->address;
  for (size_t i = 0; i < host->n_ports; i++) {
    const struct nmap_port *p = &host->ports[i];
    if (p->open && p->number != 0)
      add_port(list, options, name, p->udp, p->number, p->service, p->tunnel);
  }
}

/* Reads one start tag, after its '<'.  Sets 'empty' if it ends with '/>'. */
static int read_tag(struct xml *x, struct tag *tag, int *empty) {
  const char *name, *value;
  size_t name_len, value_len;

  tag->name = x->at;
  tag->name_len = read_name(x);
  tag->attributes = x->at;
  if (x->at == x->end)
    return cut_off(x);
  if (tag->name_len == 0)
    return xml_fail(x, "invalid element");
  while (next_attribute(x, &name, &name_len, &value, &value_len))
    ;
  if (x->error != NULL || x->truncated)
    return 0;
  *empty = *x->at == '/';
  x->at += *empty;
  if (x->at == x->end)
    return cut_off(x);
  return *x->at++ == '>' ? 1 : xml_fail(x, "invalid element");
}

/* Skips what starts with "<!" or "<?". */
static int skip_markup(struct xml *x) {
  if (starts(x->at, x->end, "<?"))
    return skip_past(x, "?>");
  if (starts(x->at, x->end, "<!--")) {
    x->at += 4;
    return skip_past(x, "-->");
  }
  if (starts(x->at, x->end, "<![CDATA["))
    return skip_past(x, "]]>");
  if (starts(x->at, x->end, "<!DOCTYPE")) {
    for (; x->at < x->end; x->at++) {
      if (*x->at == '[')
        return xml_fail(x, "a document type with declarations is not supported");
      if (*x->at == '>') {
        x->at++;
        return 1;
      }
    }
    return cut_off(x);
  }
  if (x->end - x->at < 9) /* Too short to tell. */
    return cut_off(x);
  return xml_fail(x, "invalid markup");
}

static int parse_elements(struct xml *x, const struct target_options *options, struct target_list *list, struct nmap_host *host) {
  struct tag stack[MAX_DEPTH];
  int depth = 0, finished = 0;

  for (;;) {
    struct tag tag;
    int empty = 0;
    const char *lt = memchr(x->at, '<', (size_t)(x->end - x->at));
    if (depth == 0)
      for (const char *c = x->at; c < (lt != NULL ? lt : x->end); c++)
        if (!is_space(*c))
          return xml_fail(x, "text outside of the document");
    if (lt == NULL)
      return finished ? 1 : cut_off(x);
    x->at = lt;
    if (x->end - lt < 2)
      return cut_off(x);
    if (lt[1] == '!' || lt[1] == '?') {
      if (!skip_markup(x))
        return 0;
      continue;
    }
    if (lt[1] == '/') {
      const char *name = x->at += 2;
      size_t len = read_name(x);
      skip_space(x);
      if (x->at == x->end)
        return cut_off(x);
      if (*x->at++ != '>' || depth == 0 || stack[depth - 1].name_len != len || memcmp(stack[depth - 1].name, name, len) != 0)
        return xml_fail(x, "end tag without a start");
      depth--;
      if (depth == 1 && is_name(&stack[1], "host"))
        end_host(host, options, list);
      finished = depth == 0;
      continue;
    }
    if (finished)
      return xml_fail(x, "more than one document");
    x->at++;
    if (!read_tag(x, &tag, &empty))
      return 0;
    x->root = 1;
    if (depth == MAX_DEPTH)
      return xml_fail(x, "nested too deeply");
    if (!start_element(x, &tag, stack, depth, host))
      return 0;
    if (!empty)
      stack[depth++] = tag;
    else if (depth == 0)
      finished = 1;
  }
}

static int parse_xml(const char *s, const char *end, const struct target_options *options, struct target_list *list, char *err, size_t err_len) {
  struct xml x = {s, s, end, NULL, 0, 0};
  struct nmap_host host;

  memset(&host, 0, sizeof(host));
  parse_elements(&x, options, list, &host);
  free(host.ports);
  if (!x.root)
    xml_fail(&x, "not a result of nmap");
  if (x.error != NULL) {
    snprintf(err, err_len, "%s, at byte %lu", x.error, (unsigned long)(x.at - x.start));
    return 0;
  }
  list->incomplete = x.truncated;
  return 1;
}

int targets_parse_nmap(const char *text, size_t len, const struct target_options *options, struct target_list *list, char *err, size_t err_len) {
  const char *s = text, *end = text + len;
  int ok = 0;

  memset(list, 0, sizeof(*list));
  if (starts(s, end, "\xef\xbb\xbf"))
    s += 3;
  while (s < end && is_space(*s))
    s++;
  if (s == end)
    snprintf(err, err_len, "it is empty");
  else if (*s == '<')
    ok = parse_xml(s, end, options, list, err, err_len);
  else if (*s == '#' || starts(s, end, "Host: "))
    ok = parse_grepable(s, end, options, list, err, err_len);
  else
    snprintf(err, err_len, "it has no results from nmap -oX or -oG");
  if (!ok) {
    targets_free(list);
    return 0;
  }
  remove_duplicates(list);
  for (size_t i = 0; i < list->count; i++) {
    struct target *t = &list->items[i];
    list->used[t->protocol]++;
    if (options->starttls && t->protocol != TARGET_TLS) {
      const int ssh = t->protocol == TARGET_SSH;
      char message[MAX_HOST + 128];
      list->used[t->protocol]--;
      list->skipped++;
      snprintf(message, sizeof(message), "Skipping %s://%s:%d: %s can't be combined with --rdp or STARTTLS.", ssh ? "ssh" : "ike", t->host, t->port, ssh ? "SSH" : "IKEv2");
      t->problem = copy(message);
      free(t->host);
      t->host = NULL;
    }
  }
  return 1;
}

int targets_read_nmap(FILE *f, const struct target_options *options, struct target_list *list, char *err, size_t err_len) {
  size_t size = 65536, len = 0, n;
  char *text = check(malloc(size));
  int ok = 0;

  memset(list, 0, sizeof(*list));
  while (len <= TARGETS_MAX_FILE && (n = fread(text + len, 1, size - len, f)) > 0) {
    len += n;
    if (len == size)
      text = check(realloc(text, size *= 2));
  }
  if (ferror(f))
    snprintf(err, err_len, "it could not be read");
  else if (len > TARGETS_MAX_FILE)
    snprintf(err, err_len, "it is larger than %lu MiB", (unsigned long)(TARGETS_MAX_FILE >> 20));
  else
    ok = targets_parse_nmap(text, len, options, list, err, err_len);
  free(text);
  return ok;
}
