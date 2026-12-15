/* Tests for targets.c.  Run from the top directory, as it reads tests/nmap/. */
#include "../targets.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define EXPECT(condition) do { \
    if (!(condition)) { \
      printf("FAILED line %d: %s\n", __LINE__, #condition); \
      failures++; \
    } \
  } while (0)

static const struct target_options TLS = {TARGET_TLS, 0, 0}, SSH = {TARGET_SSH, 1, 0}, IKE = {TARGET_IKE, 1, 0}, STARTTLS = {TARGET_TLS, 0, 1};

/* Writes a list as "tls www:443 | ssh ..." */
static const char *show(const struct target_list *list) {
  static char out[65536];
  static const char *const names[] = {"tls", "ssh", "ike"};
  size_t n = 0;
  out[0] = '\0';
  for (size_t i = 0; i < list->count && n < sizeof(out) - 2048; i++) {
    const struct target *t = &list->items[i];
    if (t->problem != NULL)
      n += (size_t)snprintf(out + n, sizeof(out) - n, "%s%s%s", i ? " | " : "", t->fatal ? "FATAL " : "", t->problem);
    else
      n += (size_t)snprintf(out + n, sizeof(out) - n, "%s%s %s:%d", i ? " | " : "", names[t->protocol], t->host, t->port);
  }
  return out;
}

static void check_text(int line, const char *got, const char *want) {
  if (strcmp(got, want) != 0) {
    printf("FAILED line %d:\n  got  %s\n  want %s\n", line, got, want);
    failures++;
  }
}

static void check_lines(int line, const char *text, const struct target_options *options, const char *want) {
  struct target_list list;
  FILE *f = tmpfile();
  fputs(text, f);
  rewind(f);
  targets_read(f, options, &list);
  fclose(f);
  check_text(line, show(&list), want);
  targets_free(&list);
}

/* 'want' is the list, or the start of the error after "ERROR ". */
static void check_nmap(int line, const char *text, size_t len, const struct target_options *options, const char *want) {
  struct target_list list;
  char err[160] = "", got[256];
  char *exact = malloc(len ? len : 1); /* Without a NUL, so that the sanitizer sees any read past the end. */
  memcpy(exact, text, len);
  if (targets_parse_nmap(exact, len, options, &list, err, sizeof(err)))
    check_text(line, show(&list), want);
  else {
    snprintf(got, sizeof(got), "ERROR %s", err);
    if (strncmp(want, "ERROR ", 6) == 0)
      got[strlen(want) < sizeof(got) ? strlen(want) : sizeof(got) - 1] = '\0';
    check_text(line, got, want);
    EXPECT(list.count == 0 && list.items == NULL);
  }
  targets_free(&list);
  free(exact);
}

#define LINES(text, options, want) check_lines(__LINE__, text, options, want)
#define NMAP(text, options, want) check_nmap(__LINE__, text, strlen(text), options, want)

static void test_lines(void) {
  LINES("a.example\nb.example:8443\r\n\n  \nhttps://c.example \nssh://d.example\nssh://d.example:2222\nike://e.example\nike://e.example:501\n", &TLS,
        "tls a.example:443 | tls b.example:8443 | tls c.example:443 | ssh d.example:22 | ssh d.example:2222 | ike e.example:500 | ike e.example:501");
  LINES("a\nike://b\nssh://c\n", &SSH, "ssh a:22 | ike b:500 | ssh c:22");
  LINES("a\nike://b\nssh://c\n", &IKE, "ike a:500 | ike b:500 | ssh c:22");
  LINES("a\nike://b:1\nssh://c\nd\n", &STARTTLS,
        "tls a:443 | Skipping ike://b:1: IKEv2 can't be combined with --rdp or STARTTLS. | Skipping ssh://c: SSH can't be combined with --rdp or STARTTLS. | tls d:443");
  LINES("a:\nhttps://ssh://b\n", &TLS, "tls a:443 | ssh b:22");
  for (const char *const *bad = (const char *const[]){"0", "65536", "-1", "x", "99999999999999999999", NULL}; *bad; bad++) {
    char text[64];
    snprintf(text, sizeof(text), "a\nb:%s\nc\n", *bad);
    LINES(text, &TLS, "tls a:443 | FATAL Invalid port specified.");
  }
  LINES("a:65535\na:1\na:443\na:443\n", &TLS, "tls a:65535 | tls a:1 | tls a:443 | tls a:443");
  LINES("[::1]:8443\n[2001:db8::1]\nssh://[::1]\nhttps://[fe80::1%en0]:444\nike://[::1]:\n", &TLS,
        "tls ::1:8443 | tls 2001:db8::1:443 | ssh ::1:22 | tls fe80::1%en0:444 | ike ::1:500");
  for (const char *const *bad = (const char *const[]){"[::1", "[::1]x", "[x::1]:443", "[::1%]:443", "[::1%a b]:443", "::1", "2001:db8::1", NULL}; *bad; bad++) {
    char text[64];
    snprintf(text, sizeof(text), "%s\n", *bad);
    LINES(text, &TLS, "FATAL Invalid port specified.");
  }
  LINES("[::1]:0\n", &TLS, "FATAL Invalid port specified.");
  LINES("a\nb", &TLS, "tls a:443 | tls b:443"); /* The last line may lack its line end. */
  LINES("ssh://b:2222", &TLS, "ssh b:2222");
  LINES("", &TLS, "");
  LINES("\n", &TLS, "");
}

static char *load(const char *path, size_t *len) {
  static char text[16384];
  FILE *f = fopen(path, "r");
  if (f == NULL) {
    printf("FAILED: can't open %s\n", path);
    exit(1);
  }
  *len = fread(text, 1, sizeof(text), f);
  fclose(f);
  return text;
}

static void test_samples(void) {
  static const struct { const char *path, *host; } samples[] = {{"tests/nmap/sample-xml.txt", "www.example.test"}, {"tests/nmap/sample-grepable.txt", "192.0.2.1"}};

  for (int s = 0; s < 2; s++) {
    const char *h = samples[s].host;
    struct target_list list;
    char err[160], want[512];
    size_t len, seen = 0;
    char *text = load(samples[s].path, &len);

    snprintf(want, sizeof(want), "ssh %s:22 | tls %s:443 | tls %s:8443 | tls %s:9443 | ike %s:500 | tls 2001:db8::5:443", h, h, h, h, h);
    check_nmap(__LINE__, text, len, &TLS, want);
    snprintf(want, sizeof(want), "ssh %s:22", h);
    check_nmap(__LINE__, text, len, &SSH, want);
    snprintf(want, sizeof(want), "ike %s:500", h);
    check_nmap(__LINE__, text, len, &IKE, want);
    snprintf(want, sizeof(want), "Skipping ssh://%s:22: SSH can't be combined with --rdp or STARTTLS. | tls %s:443 | tls %s:8443 | tls %s:9443 | "
             "Skipping ike://%s:500: IKEv2 can't be combined with --rdp or STARTTLS. | tls 2001:db8::5:443", h, h, h, h, h);
    check_nmap(__LINE__, text, len, &STARTTLS, want);

    EXPECT(targets_parse_nmap(text, len, &TLS, &list, err, sizeof(err)));
    EXPECT(list.used[TARGET_TLS] == 4 && list.used[TARGET_SSH] == 1 && list.used[TARGET_IKE] == 1);
    EXPECT(list.skipped == 2 && list.invalid == 0 && list.duplicates == 1 && !list.incomplete);
    targets_free(&list);

    /* Cut anywhere, it is either refused or known to be incomplete, and never has a target that the whole file doesn't have. */
    for (size_t cut = 0; cut < len; cut++) {
      char *exact = malloc(cut + 1);
      memcpy(exact, text, cut);
      if (targets_parse_nmap(exact, cut, &TLS, &list, err, sizeof(err))) {
        if (!list.incomplete && cut < len - 100) {
          printf("FAILED: %s cut at %zu counts as complete\n", samples[s].path, cut);
          failures++;
        }
        for (size_t i = 0; i < list.count; i++)
          EXPECT(strcmp(list.items[i].host, h) == 0 || strcmp(list.items[i].host, "2001:db8::5") == 0);
        seen |= (size_t)1 << list.count;
        targets_free(&list);
      }
      free(exact);
    }
    EXPECT(seen & 1 && seen & (1 << 5) && seen & (1 << 6));

    /* One changed byte must not break anything; the sanitizers look for that. */
    for (size_t at = 0; at < len; at++)
      for (int c = (int)(at % 16); c < 256; c += 16) {
        char old = text[at];
        text[at] = (char)c;
        if (targets_parse_nmap(text, len, &TLS, &list, err, sizeof(err)))
          targets_free(&list);
        text[at] = old;
      }
  }
}

#define HOST(inside) "<nmaprun><host>" inside "</host></nmaprun>"
#define ADDRESS "<address addr='192.0.2.9' addrtype='ipv4'/>"
#define PORT(protocol, number, service) "<ports><port protocol='" protocol "' portid='" number "'><state state='open'/>" service "</port></ports>"

static void test_services(void) {
  /* By name, with or without a probe. */
  NMAP(HOST(ADDRESS PORT("tcp", "465", "<service name='smtps'/>")), &TLS, "tls 192.0.2.9:465");
  NMAP(HOST(ADDRESS PORT("tcp", "465", "<service name='urd'/>")), &TLS, "tls 192.0.2.9:465");
  NMAP(HOST(ADDRESS PORT("tcp", "3269", "<service name='globalcatLDAPssl'/>")), &TLS, "tls 192.0.2.9:3269");
  NMAP(HOST(ADDRESS PORT("tcp", "8443", "<service name='pcsync-https'/>")), &TLS, "tls 192.0.2.9:8443");
  NMAP(HOST(ADDRESS PORT("tcp", "7", "<service name='ssh'/>")), &TLS, "ssh 192.0.2.9:7");
  NMAP(HOST(ADDRESS PORT("tcp", "7", "<service name='imap' tunnel='ssl'/>")), &TLS, "tls 192.0.2.9:7");
  /* By port, only if the service isn't known. */
  NMAP(HOST(ADDRESS PORT("tcp", "443", "<service name='unknown'/>")), &TLS, "tls 192.0.2.9:443");
  NMAP(HOST(ADDRESS PORT("tcp", "443", "<service name='http'/>")), &TLS, "");
  NMAP(HOST(ADDRESS PORT("tcp", "444", "")), &TLS, "");
  /* These need STARTTLS, or are no TLS at all. */
  for (const char *const *name = (const char *const[]){"smtp", "imap", "pop3", "ldap", "ftp", "postgresql", "ms-wbt-server", "submission", NULL}; *name; name++) {
    char text[512];
    snprintf(text, sizeof(text), HOST(ADDRESS PORT("tcp", "25", "<service name='%s'/>")), *name);
    NMAP(text, &TLS, "");
  }
  NMAP(HOST(ADDRESS PORT("udp", "500", "")), &TLS, "ike 192.0.2.9:500");
  NMAP(HOST(ADDRESS PORT("udp", "443", "<service name='https'/>")), &TLS, ""); /* QUIC alone can't be tested. */
  NMAP(HOST(ADDRESS PORT("tcp", "500", "<service name='isakmp'/>")), &TLS, "");
  NMAP(HOST(ADDRESS PORT("sctp", "443", "<service name='https'/>")), &TLS, "");
}

static void test_xml(void) {
#define HTTPS PORT("tcp", "443", "<service name='https'/>")
#define NAMED(name) HOST(ADDRESS "<hostnames><hostname type='user' name='" name "'/></hostnames>" HTTPS)
  NMAP(NAMED("a_b-c.example"), &TLS, "tls a_b-c.example:443");
  NMAP(NAMED("&#97;&#x2E;example"), &TLS, "tls a.example:443");
  NMAP("\xef\xbb\xbf\n" NAMED("2001:DB8::9") "\n", &TLS, "tls 2001:DB8::9:443");
  /* Anything odd in the name means that the address is used. */
  NMAP(NAMED("a&amp;b"), &TLS, "tls 192.0.2.9:443");
  NMAP(NAMED("a&#10;b"), &TLS, "tls 192.0.2.9:443");
  NMAP(NAMED("a&#xe9;b"), &TLS, "tls 192.0.2.9:443");
  NMAP(NAMED("a\xc3\xa9" "b"), &TLS, "tls 192.0.2.9:443");
  NMAP(NAMED("a\x1b[31mb"), &TLS, "tls 192.0.2.9:443");
  NMAP(NAMED("-oProxyCommand"), &TLS, "tls 192.0.2.9:443");
  NMAP(NAMED("a:443"), &TLS, "tls 192.0.2.9:443");
  NMAP(NAMED("a/b"), &TLS, "tls 192.0.2.9:443");
  NMAP(NAMED(""), &TLS, "tls 192.0.2.9:443");
  NMAP(HOST("<address addr='x y' addrtype='ipv4'/>" HTTPS), &TLS, "");
  NMAP(HOST("<address addr='02:00:00:00:00:01' addrtype='mac'/>" HTTPS), &TLS, "");
  NMAP(HOST(HTTPS), &TLS, "");
  /* Values that are too long are not used. */
  char text[2048], name[600];
  memset(name, 'a', sizeof(name));
  name[253] = '\0';
  snprintf(text, sizeof(text), NAMED("%s"), name);
  NMAP(text, &TLS, (snprintf(name + 300, 300, "tls %s:443", name), name + 300));
  name[253] = 'a';
  name[254] = '\0';
  snprintf(text, sizeof(text), NAMED("%s"), name);
  NMAP(text, &TLS, "tls 192.0.2.9:443");

  /* Only the places where nmap puts things count. */
  NMAP("<nmaprun><hosthint>" ADDRESS HTTPS "</hosthint></nmaprun>", &TLS, "");
  NMAP("<nmaprun>" ADDRESS HTTPS "</nmaprun>", &TLS, "");
  NMAP(HOST(ADDRESS "<x><ports><port protocol='tcp' portid='443'><state state='open'/></port></ports></x>"), &TLS, "");
  NMAP(HOST(ADDRESS "<!-- " HTTPS " --><![CDATA[" HTTPS "]]>"), &TLS, "");
  NMAP(HOST(ADDRESS "<ports><port protocol='tcp' portid='443'><state state='filtered'/></port></ports>"), &TLS, "");
  NMAP(HOST(ADDRESS HTTPS) "<!-- end -->", &TLS, "tls 192.0.2.9:443");
  NMAP("<nmaprun/>", &TLS, "");
  NMAP("<!DOCTYPE nmaprun SYSTEM 'file:///etc/passwd'>" HOST(ADDRESS HTTPS), &TLS, "tls 192.0.2.9:443");

  NMAP("<!DOCTYPE x [<!ENTITY a 'b'>]>" HOST(ADDRESS HTTPS), &TLS, "ERROR a document type with declarations");
  NMAP(NAMED("&a;"), &TLS, "ERROR unknown entity");
  NMAP(NAMED("&lt"), &TLS, "ERROR unknown entity");
  NMAP(NAMED("&#0;"), &TLS, "ERROR invalid character reference");
  NMAP(NAMED("&#x110000;"), &TLS, "ERROR invalid character reference");
  NMAP(NAMED("&#99999999999999999999999;"), &TLS, "ERROR invalid character reference");
  NMAP(NAMED("&#;"), &TLS, "ERROR invalid character reference");
  NMAP(NAMED("&#12"), &TLS, "ERROR invalid character reference");
  NMAP(NAMED("a' name='b"), &TLS, "ERROR the same attribute twice");
  NMAP(HOST(ADDRESS PORT("tcp", "65536", "")), &TLS, "ERROR invalid port number");
  NMAP(HOST(ADDRESS PORT("tcp", "", "")), &TLS, "ERROR invalid port number");
  NMAP("<html></html>", &TLS, "ERROR not a result of nmap");
  NMAP("<", &TLS, "ERROR not a result of nmap");
  NMAP("<nmaprun><host></nmaprun>", &TLS, "ERROR end tag without a start");
  NMAP("<nmaprun></nmaprun><nmaprun/>", &TLS, "ERROR more than one document");
  NMAP("<nmaprun></nmaprun> x", &TLS, "ERROR text outside");
  NMAP("<nmaprun a=b>", &TLS, "ERROR attribute value without quotes");
  NMAP("<nmaprun a='<'>", &TLS, "ERROR '<' in an attribute value");
  NMAP("<nmaprun a='b'c='d'>", &TLS, "ERROR invalid attribute");
  NMAP("<nmaprun a>", &TLS, "ERROR attribute without a value");
  NMAP("<nmaprun><!ELEMENT x></nmaprun>", &TLS, "ERROR invalid markup");
  NMAP("", &TLS, "ERROR it is empty");
  NMAP("www.example.test\n", &TLS, "ERROR it has no results");

  char *deep = malloc(100000);
  size_t n = (size_t)snprintf(deep, 100000, "<nmaprun>");
  for (int i = 0; i < 20000; i++)
    n += (size_t)snprintf(deep + n, 100000 - n, "<a>");
  check_nmap(__LINE__, deep, n, &TLS, "ERROR nested too deeply");
  free(deep);
}

static void test_grepable(void) {
#define DONE "# Nmap done at x\n"
  NMAP("Host: 192.0.2.1 ()\tPorts: 443/open/tcp//https///\r\n" DONE, &TLS, "tls 192.0.2.1:443");
  /* The name is from reverse DNS, so whoever owns the address chose it. */
  NMAP("Host: 192.0.2.1 (elsewhere.example)\tPorts: 443/open/tcp//https///\n" DONE, &TLS, "tls 192.0.2.1:443");
  NMAP("Host: 192.0.2.1 ()\tPorts: 443/open/tcp//ssl|unknown///, 444/open/tcp//ssl|http?///, 22/open/tcp//ssh?///\n" DONE, &TLS,
       "tls 192.0.2.1:443 | tls 192.0.2.1:444 | ssh 192.0.2.1:22");
  NMAP("Host: evil\x1b[1m ()\tPorts: 443/open/tcp//https///\n" DONE, &TLS, "");
  NMAP("Host: 192.0.2.1 ()\tPorts: 443/open/tcp//https///x\n" DONE, &TLS, "ERROR line 1 is not valid");
  NMAP("# x\nHost: 192.0.2.1 ()\tPorts: 70000/open/tcp//https///\n" DONE, &TLS, "ERROR line 2 is not valid");
  NMAP("Host: 192.0.2.1 ()\tPorts: \n" DONE, &TLS, "ERROR line 1 is not valid");
  NMAP("Host: 192.0.2.1 ()\tStatus: Up\nrubbish\n" DONE, &TLS, "ERROR line 2 is not from nmap -oG");
  NMAP("# Nmap 7.95 scan initiated\nNmap scan report for a (192.0.2.1)\n", &TLS, "ERROR this is nmap's normal output");
  NMAP("# Nmap 7.95 scan initiated\n", &TLS, "ERROR it has no results");
  NMAP("# Nmap 7.95 scan initiated\n" DONE, &TLS, ""); /* No host was up. */
  NMAP("Host: ", &TLS, "");
  NMAP("Host: \t", &TLS, "");
}

/* Compares the check of IPv6 addresses with the system's. */
static void test_addresses(void) {
  static const char alphabet[] = "::::..0129afF";
  char s[96];
  unsigned char out[16];
  unsigned valid = 0;

  srand(1);
  for (int i = 0; i < 300000; i++) {
    size_t n = 0;
    if (i % 2) { /* Groups, and some noise. */
      int groups = 1 + rand() % 9;
      for (int g = 0; g < groups; g++)
        n += (size_t)snprintf(s + n, sizeof(s) - n, "%s%.*x", g ? (rand() % 8 ? ":" : "::") : (rand() % 8 ? "" : "::"), rand() % 12 == 0 ? 0 : 1, (unsigned)rand() % 0x11000);
      if (rand() % 4 == 0 && n < sizeof(s) - 16)
        snprintf(s + n, sizeof(s) - n, ":%d.%d.%d.%d", rand() % 260, rand() % 256, rand() % 256, rand() % 256);
    } else {
      size_t len = (size_t)(rand() % 12);
      for (; n < len; n++)
        s[n] = alphabet[rand() % (int)(sizeof(alphabet) - 1)];
      s[n] = '\0';
    }
    int want = inet_pton(AF_INET6, s, out) == 1;
    valid += (unsigned)want;
    if (targets_valid_ipv6(s) != want) {
      /* Some C libraries accept more, such as 2::01219 with five digits; being stricter is fine. */
      if (!want) {
        printf("FAILED: %s is not an IPv6 address\n", s);
        failures++;
        break;
      }
    }
  }
  EXPECT(valid > 1000);
  for (const char *const *good = (const char *const[]){"::", "::1", "1::", "1:2:3:4:5:6:7:8", "::ffff:192.0.2.1", "1:2:3:4:5:6:1.2.3.4", "fe80::1", NULL}; *good; good++)
    EXPECT(targets_valid_ipv6(*good));
  for (const char *const *bad = (const char *const[]){"", ":", ":::", "1", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1::2::3", "12345::", "::1%en0", "::g", "1:", ":1", "::1.2.3", "::256.1.1.1", NULL}; *bad; bad++)
    EXPECT(!targets_valid_ipv6(*bad));
  EXPECT(targets_valid_host("a.example.") && targets_valid_host("192.0.2.1") && targets_valid_host("_x"));
  EXPECT(!targets_valid_host("") && !targets_valid_host(".a") && !targets_valid_host("a..b") && !targets_valid_host("a b") && !targets_valid_host("-a") && !targets_valid_host("."));
}

int main(void) {
  test_lines();
  test_samples();
  test_services();
  test_xml();
  test_grepable();
  test_addresses();
  if (failures == 0)
    printf("test_targets: all tests passed\n");
  return failures != 0;
}
