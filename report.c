/*
 * The HTML report.  See report.h.
 *
 * Nearly all text in it comes from servers that may be hostile, so every string
 * from the JSON goes through put_text(), and never into a tag, a style, an id or
 * a class.  There are no style attributes either, because the page's own
 * Content-Security-Policy would refuse them.
 */
#include "report.h"

#include <stddef.h>
#include <string.h>

#include "json.h"
#include "pqc.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

/* With at most this many hosts, their sections start open. */
#define OPEN_HOSTS 3

/* The SHA-256 of STYLE, in base64, for the Content-Security-Policy.  tests/check_report.py prints the right value when it differs. */
#define STYLE_HASH "r9UdxhpaBPisllqVghLc4lf6znjUoyS2t+p34nuUVNE="

static const char STYLE[] =
  ":root{color-scheme:light dark;--bg:#fff;--ink:#1c2329;--soft:#55606a;--rule:#d9dee2;--tint:#f5f7f8;--link:#1d5283;"
  "--red:#b3261e;--amber:#8f4e00;--blue:#1d5f94;--green:#1c6b42;--violet:#6a5a8c;--slate:#4d5861;--grey:#7d8891}\n"
  "@media (prefers-color-scheme:dark){:root{--bg:#14181c;--ink:#e3e7ea;--soft:#a5b0b9;--rule:#353d44;--tint:#1c2227;--link:#8fc1ec;"
  "--red:#f2938b;--amber:#e6ae62;--blue:#7db8e8;--green:#7cc79d;--violet:#b9a9dc;--slate:#b4bec6;--grey:#78838c}}\n"
  "*{box-sizing:border-box}\n"
  "html{-webkit-text-size-adjust:100%;text-size-adjust:100%}\n"
  "body{margin:0;background:var(--bg);color:var(--ink);font:1rem/1.55 system-ui,-apple-system,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;overflow-wrap:anywhere}\n"
  "header,main,footer{max-width:64rem;margin:0 auto;padding:0 1.5rem}\n"
  "header{padding-top:3rem}\n"
  "footer{padding-top:1.25rem;padding-bottom:3rem;color:var(--soft);font-size:.875rem}\n"
  "h1,h2,.lead{font-family:Charter,'Bitstream Charter','Iowan Old Style',Cambria,Georgia,serif;font-weight:600;line-height:1.25;text-wrap:balance}\n"
  "h1{margin:0;font-size:1.25rem;color:var(--soft)}\n"
  "h2{margin:3.25rem 0 .75rem;font-size:1.5rem}\n"
  "h3{margin:1.75rem 0 .5rem;font-size:1.0625rem}\n"
  "h4{margin:1.75rem 0 .5rem;font-size:1rem}\n"
  "p{margin:.5rem 0;max-width:44rem;text-wrap:pretty}\n"
  ".lead{margin:.5rem 0 1rem;font-size:2.125rem;max-width:none}\n"
  ".soft,caption{color:var(--soft)}\n"
  ".small{font-size:.875rem}\n"
  "a{color:var(--link);text-underline-offset:.15em}\n"
  "a:focus-visible,summary:focus-visible,pre:focus-visible{outline:3px solid var(--link);outline-offset:2px}\n"
  "nav ul{display:flex;flex-wrap:wrap;gap:.25rem 1.5rem;margin:1.5rem 0 0;padding:.75rem 0;list-style:none;border-top:1px solid var(--rule);border-bottom:1px solid var(--rule)}\n"
  "code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.875em}\n"
  "pre{margin:.5rem 0;padding:.75rem 1rem;background:var(--tint);border:1px solid var(--rule);border-radius:4px;overflow-x:auto;overflow-wrap:normal;line-height:1.5}\n"
  "bdi{unicode-bidi:isolate}\n"
  ".bar{display:block;width:100%;height:1.25rem;margin:1.75rem 0 1rem}\n"
  ".v{white-space:nowrap;font-weight:600}\n"
  ".v::before{content:'';display:inline-block;width:.7em;height:.7em;margin-right:.5em;border-radius:2px;background:var(--c)}\n"
  ".bar rect{fill:var(--c)}\n"
  ".not-ready,.fail{--c:var(--red)}.action-required,.warn{--c:var(--amber)}.inconclusive{--c:var(--violet)}.unreachable{--c:var(--slate)}"
  ".key-exchange-ready{--c:var(--blue)}.post-quantum,.pass{--c:var(--green)}.none{--c:var(--grey)}.info{--c:var(--soft)}\n"
  ".s{color:var(--c);font-weight:600}\n"
  "table{width:100%;border-collapse:collapse;margin:.5rem 0 1rem;font-size:.9375rem}\n"
  "caption{text-align:left;padding:0 0 .5rem;font-size:.875rem}\n"
  "th,td{padding:.5rem 1.25rem .5rem 0;text-align:left;vertical-align:top;border-bottom:1px solid var(--rule);font-variant-numeric:tabular-nums}\n"
  "th:last-child,td:last-child{padding-right:0}\n"
  "thead th{color:var(--soft);font-size:.8125rem;font-weight:600;white-space:nowrap}\n"
  "tbody th{font-weight:400;min-width:15rem}\n"
  ".changes table{table-layout:fixed}.changes .v{white-space:normal}.changes th:nth-child(1){width:27%}.changes th:nth-child(2){width:8%}.changes th:nth-child(3),.changes th:nth-child(4){width:18%}\n"
  "td[data-label='Key exchange']{min-width:10.5rem}\n"
  "td ul{margin:0;padding-left:1.1rem}\n"
  ".fixes{padding-left:1.5rem}.fixes li{margin:0 0 1.1rem;padding-left:.35rem}.fixes p{margin:.15rem 0}\n"
  ".findings{margin:0;padding:0;list-style:none}\n"
  ".findings li{display:grid;grid-template-columns:5.5rem 1fr;padding:.6rem 0;border-top:1px solid var(--rule)}\n"
  ".findings li:last-child{border-bottom:1px solid var(--rule)}\n"
  ".findings p{margin:0 0 .25rem}\n"
  ".algs{margin:.5rem 0;padding:0;list-style:none}.algs li{margin:.15rem 0}\n"
  ".facts{display:grid;grid-template-columns:max-content 1fr;gap:.25rem 1.5rem;margin:.75rem 0}\n"
  ".facts dt{color:var(--soft)}.facts dd{margin:0}\n"
  ".host{border-top:1px solid var(--rule);scroll-margin-top:.5rem}\n"
  ".host:last-child{border-bottom:1px solid var(--rule)}\n"
  "summary{display:flex;flex-wrap:wrap;align-items:baseline;gap:.1rem 1rem;padding:.75rem 0;cursor:pointer;list-style:none}\n"
  "summary::-webkit-details-marker{display:none}\n"
  "summary::before{content:'+';width:1ch;color:var(--soft);font-family:ui-monospace,Menlo,Consolas,monospace}\n"
  "details[open]>summary::before,.host:target summary::before{content:'\\2212'}\n"
  "summary h3{margin:0;flex:1 1 14rem;min-width:0}\n"
  "summary:hover h3{text-decoration:underline;text-underline-offset:.15em}\n"
  ".body{padding:0 0 2rem 2ch}\n"
  /* A link to a host shows its details at once.  Without ::details-content, the reader has to open them. */
  ".host:target>details::details-content{content-visibility:visible;block-size:auto}\n"
  /* On a phone each row becomes a block, with the column's name before each value. */
  "@media screen and (max-width:50rem){header,main,footer{padding-left:1rem;padding-right:1rem}header{padding-top:1.75rem}.lead{font-size:1.625rem}"
  "table,tbody,caption,tr,td,tbody th{display:block}tbody th,td[data-label]{min-width:0}thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}"
  "tr{padding:.6rem 0;border-bottom:1px solid var(--rule)}th,td{padding:.1rem 0;border:0}"
  "td::before{content:attr(data-label) ': ';color:var(--soft);font-size:.8125rem}"
  ".findings li{display:block}.facts{display:block}.facts dd{margin:0 0 .5rem}.body{padding-left:0}}\n"
  "@page{margin:18mm 16mm}\n"
  "@media print{:root{color-scheme:light;--bg:#fff;--ink:#000;--soft:#444;--rule:#bbb;--tint:#fff;--link:#000;"
  "--red:#b3261e;--amber:#8f4e00;--blue:#1d5f94;--green:#1c6b42;--violet:#6a5a8c;--slate:#4d5861;--grey:#7d8891}"
  "html{font-size:9.5pt}tbody th{min-width:12rem}td[data-label='Key exchange']{min-width:9rem}th,td{padding-right:.8rem}header,main,footer{max-width:none;padding:0}nav,.back,summary::before{display:none}"
  ".v::before,.bar{print-color-adjust:exact;-webkit-print-color-adjust:exact}"
  "h2,h3,h4,summary,caption{break-after:avoid}tr,.findings li,.fixes li{break-inside:avoid}pre{white-space:pre-wrap;overflow-wrap:anywhere}"
  "details::details-content{content-visibility:visible;block-size:auto}}\n";

/* Returns the length of the valid UTF-8 character at s and stores its code point, or returns 0.  Stops at a NUL. */
static size_t decode_utf8(const unsigned char *s, unsigned long *code) {
  static const unsigned long smallest[] = {0, 0, 0x80, 0x800, 0x10000};
  size_t n = s[0] < 0x80 ? 1 : (s[0] & 0xe0) == 0xc0 ? 2 : (s[0] & 0xf0) == 0xe0 ? 3 : (s[0] & 0xf8) == 0xf0 ? 4 : 0;

  if (n == 0)
    return 0;
  *code = n == 1 ? s[0] : s[0] & (0xffu >> (n + 1));
  for (size_t i = 1; i < n; i++) {
    if ((s[i] & 0xc0) != 0x80)
      return 0;
    *code = *code << 6 | (s[i] & 0x3fu);
  }
  if (*code < smallest[n] || *code > 0x10ffff || (*code >= 0xd800 && *code <= 0xdfff))
    return 0;
  return n;
}

/* Characters that can't be seen, or that change the direction of the text around them.  They can disguise a name. */
static int is_hidden(unsigned long c) {
  static const struct {
    unsigned long first, last;
  } ranges[] = {
    {0x00, 0x1f}, {0x7f, 0x9f}, {0xad, 0xad}, {0x34f, 0x34f}, {0x61c, 0x61c}, {0x115f, 0x1160}, {0x17b4, 0x17b5}, {0x180b, 0x180f},
    {0x200b, 0x200f}, {0x2028, 0x202e}, {0x2060, 0x206f}, {0x3164, 0x3164}, {0xfe00, 0xfe0f}, {0xfeff, 0xfeff}, {0xffa0, 0xffa0},
    {0xfff0, 0xfffb}, {0xfffe, 0xffff}, {0xe0000, 0xe0fff}};
  for (size_t i = 0; i < COUNT(ranges); i++)
    if (c >= ranges[i].first && c <= ranges[i].last)
      return 1;
  return 0;
}

/* The only way for text from the JSON into the page.  Safe in an element and in a quoted attribute.
   'lines' keeps line breaks and tabs, for <pre>. */
static void put_escaped(FILE *f, const char *text, int lines) {
  const unsigned char *s = (const unsigned char *)text;

  while (s != NULL && *s != '\0') {
    unsigned long code = 0;
    size_t n = decode_utf8(s, &code);
    if (n == 0) {
      fputs("&#xfffd;", f);
      s++;
      continue;
    }
    switch (code) {
      case '&': fputs("&amp;", f); break;
      case '<': fputs("&lt;", f); break;
      case '>': fputs("&gt;", f); break;
      case '"': fputs("&quot;", f); break;
      case '\'': fputs("&#39;", f); break;
      default:
        if (lines && (code == '\n' || code == '\t'))
          fputc((int)code, f);
        else if (is_hidden(code))
          fprintf(f, code > 0xffff ? "\\u{%lx}" : "\\u%04lx", code);
        else
          fwrite(s, 1, n, f);
    }
    s += n;
  }
}

static void put_text(FILE *f, const char *text) {
  put_escaped(f, text, 0);
}

/* A string member, or NULL if it is missing, empty or something else. */
static const char *str(const struct json *object, const char *key) {
  const char *s = json_string(json_member(object, key));
  return s != NULL && s[0] != '\0' ? s : NULL;
}

static int is(const char *a, const char *b) {
  return a != NULL && b != NULL && strcmp(a, b) == 0;
}

/* Counts come from a document, so a negative one is possible. */
static long count_of(const struct json *object, const char *key) {
  long n = json_int(json_member(object, key), 0);
  return n > 0 ? n : 0;
}

static const char *plural(long n) {
  return n == 1 ? "" : "s";
}

/* 1 for https:// with a plain host name, and a path of characters that a URL may have. */
static int is_safe_url(const char *s) {
  static const char alnum[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  size_t host = 0, rest;

  if (strncmp(s, "https://", 8) != 0 || strlen(s) > 500)
    return 0;
  s += 8;
  if (strspn(s, alnum) == 0)
    return 0;
  while (s[host] != '\0' && (strchr(alnum, s[host]) != NULL || s[host] == '-' || s[host] == '.'))
    host++;
  if (memchr(s, '.', host) == NULL || s[host - 1] == '.' || (s[host] != '\0' && s[host] != '/'))
    return 0;
  for (rest = host; s[rest] != '\0'; rest++)
    if (strchr(alnum, s[rest]) == NULL && strchr("/-._~?#=&%+:,;()", s[rest]) == NULL)
      return 0;
  return 1;
}

static void put_source(FILE *f, const char *source) {
  if (source != NULL && is_safe_url(source)) {
    fputs("<a rel=\"noopener noreferrer\" href=\"", f);
    put_text(f, source);
    fputs("\">", f);
    put_text(f, source);
    fputs("</a>", f);
  } else
    put_text(f, source);
}

/* Shows "2026-12-15T13:18:07Z" as "15 December 2026, 13:18 UTC", and anything else as it is. */
static void put_time(FILE *f, const char *iso) {
  static const char *const months[] = {"January", "February", "March", "April", "May", "June", "July",
                                       "August", "September", "October", "November", "December"};
  static const char shape[] = "dddd-dd-ddTdd:dd:ddZ";
  int ok = iso != NULL && strlen(iso) == sizeof(shape) - 1;

  for (size_t i = 0; ok && i < sizeof(shape) - 1; i++)
    ok = shape[i] == 'd' ? iso[i] >= '0' && iso[i] <= '9' : iso[i] == shape[i];
  int month = ok ? (iso[5] - '0') * 10 + iso[6] - '0' : 0;
  if (month < 1 || month > 12) {
    put_text(f, iso);
    return;
  }
  fprintf(f, "<time datetime=\"%s\">%d %s %.4s, %.5s UTC</time>", iso, (iso[8] - '0') * 10 + iso[9] - '0', months[month - 1], iso, iso + 11);
}

/* What the page calls things.  Ids that aren't here are shown as they are. */
struct label {
  const char *id, *text;
};

static void put_label(FILE *f, const struct label *labels, size_t n, const char *id) {
  for (size_t i = 0; i < n; i++)
    if (is(id, labels[i].id)) {
      fputs(labels[i].text, f);
      return;
    }
  put_text(f, id);
}

static const struct label KINDS[] = {
  {"classical", "Classical"}, {"hybrid", "Hybrid post-quantum"}, {"pure", "Pure post-quantum"},
  {"obsolete", "Obsolete draft, not used by current clients"}, {"draft", "Hybrid post-quantum, from a draft"},
  {"unproven", "Chosen by the server, but no handshake with it completes"}, {"weak", "Weak"}, {"mlkem", "Post-quantum (ML-KEM)"},
  {"mlkem-draft", "Post-quantum (ML-KEM), from a draft"}, {"sntrup", "Post-quantum (NTRU Prime)"}, {"pq", "Post-quantum"}};
static const struct label PROOFS[] = {
  {"proven", "Proven: a complete exchange worked"}, {"failed", "Failed: no exchange completes"},
  {"unverified", "Not verified: no exchange could be completed either way"}, {"untested", "Not tested"}};
static const struct label MET[] = {{"yes", "Yes"}, {"no", "No"}, {"unknown", "Not known"}};
static const struct label DUE[] = {{"met", "Met"}, {"due", "Due"}, {"overdue", "Overdue"}, {"unknown", "Not known"}};
static const struct label SHARES[] = {{"bad-mlkem-key", "Invalid ML-KEM key"}, {"short", "One byte short"}, {"zero-x25519", "All-zero X25519 key"}};
static const struct label REPLIES[] = {
  {"refused", "Refused"}, {"closed", "Refused by closing the connection"}, {"retry", "Asked for a retry"},
  {"accepted", "Accepted, which it should not be"}, {"silent", "No answer"}, {"untested", "Not tested"}};
#define PUT_LABEL(f, labels, id) put_label(f, labels, COUNT(labels), id)

/* The verdicts, most urgent first.  This is also the order of the hosts. */
enum verdict { NOT_READY, ACTION_REQUIRED, INCONCLUSIVE, UNREACHABLE, KEX_READY, POST_QUANTUM, NOT_ASSESSED, VERDICTS };
static const struct {
  const char *id, *label, *meaning;
} VERDICT[VERDICTS] = {
  {"not-ready", "Not ready", "No standard post-quantum key exchange. Traffic recorded today could be decrypted later."},
  {"action-required", "Action required", "Post-quantum key exchange works, but something else needs fixing now."},
  {"inconclusive", "Inconclusive", "Too little could be checked for a verdict. Scan again."},
  {"unreachable", "Unreachable", "No connection could be made, so nothing is known."},
  {"key-exchange-ready", "Key exchange ready", "Traffic is protected against later decryption. Certificates or host keys are still classical."},
  {"post-quantum", "Post-quantum", "Key exchange and authentication are both post-quantum."},
  {"none", "Not assessed", "Scanned without a verdict on post-quantum readiness."},
};

static void put_verdict(FILE *f, enum verdict v) {
  fprintf(f, "<span class=\"v %s\">%s</span>", VERDICT[v].id, VERDICT[v].label);
}

enum protocol { TLS, SSH, IKE, PLAIN };

/* One entry of "results", and where its parts are. */
struct host {
  const struct json *json;
  const struct json *result; /* Its "pqc", "ssh" or "ike" object, or NULL. */
  enum protocol protocol;
  enum verdict verdict;
};

static struct host read_host(const struct json *json) {
  static const struct {
    const char *key;
    enum protocol protocol;
  } keys[] = {{"pqc", TLS}, {"ssh", SSH}, {"ike", IKE}};
  struct host h = {json, NULL, PLAIN, NOT_ASSESSED};

  for (size_t i = 0; i < COUNT(keys) && h.result == NULL; i++)
    if ((h.result = json_member(json, keys[i].key)) != NULL)
      h.protocol = keys[i].protocol;
  const int connected = json_true(json_member(json, "connected"));
  if (h.result == NULL) {
    if (!connected)
      h.verdict = UNREACHABLE;
  } else {
    /* As in the summary: a silent IKEv2 responder has a result, so it is inconclusive. */
    const char *id = str(h.result, "verdict");
    h.verdict = INCONCLUSIVE;
    for (int v = 0; v < VERDICTS && connected; v++)
      if (v != UNREACHABLE && v != NOT_ASSESSED && is(id, VERDICT[v].id))
        h.verdict = (enum verdict)v;
  }
  return h;
}

/* Results of older versions don't say what a server that couldn't be reached was, so don't guess. */
static void put_protocol(FILE *f, const struct host *h) {
  static const char *const names[] = {"TLS", "SSH", "IKEv2", "TLS"};
  static const char *const ids[] = {"tls", "ssh", "ike"};
  const char *id = str(h->json, "protocol");
  if (h->result == NULL)
    for (size_t i = 0; i < COUNT(ids); i++)
      if (is(id, ids[i])) {
        fputs(names[i], f);
        return;
      }
  fputs(h->verdict == UNREACHABLE ? "Not known" : names[h->protocol], f);
}

/* host:port, which keeps its order whatever script the name is in. */
static void put_address(FILE *f, const struct json *object) {
  const char *host = str(object, "host");
  long port = json_int(json_member(object, "port"), -1);
  int v6 = host != NULL && strchr(host, ':') != NULL && host[0] != '[';

  fputs("<bdi>", f);
  if (host == NULL)
    fputs("(no host name)", f);
  else {
    fputs(v6 ? "[" : "", f);
    put_text(f, host);
    fputs(v6 ? "]" : "", f);
  }
  fputs("</bdi>", f);
  if (port >= 0)
    fprintf(f, ":%ld", port);
}

/* The result of the test that completes an SSH key exchange, or NULL if there was none. */
static const char *kex_proof(const struct json *ssh, const char *name) {
  for (const struct json *p = json_first(json_member(ssh, "kex_proofs")); p != NULL; p = json_next(p))
    if (name != NULL && is(name, str(p, "kex")))
      return str(p, "result");
  return NULL;
}

/* What protects the key exchange with a current client, for the table of hosts. */
static void put_key_exchange(FILE *f, const struct host *h) {
  const struct json *first;
  const char *name;

  if (h->verdict == UNREACHABLE || h->result == NULL) {
    fputs(h->verdict == UNREACHABLE ? "Not known" : "Not assessed", f);
    return;
  }
  switch (h->protocol) {
    case TLS:
      /* A server with only post-quantum certificates refuses browsers, but not other clients. */
      name = str(h->result, "browser_group");
      for (const struct json *g = json_first(json_member(h->result, "groups")); g != NULL && name == NULL; g = json_next(g))
        if (is(str(g, "kind"), "hybrid") || is(str(g, "kind"), "pure"))
          name = str(g, "name");
      if (name == NULL && h->verdict != INCONCLUSIVE)
        name = "None with TLSv1.3";
      break;
    case SSH:
      first = json_first(json_member(h->result, "key_exchange"));
      name = str(first, "name");
      for (const struct json *k = first; k != NULL; k = json_next(k)) {
        const char *kind = str(k, "kind");
        if (kind == NULL || is(kind, "classical") || is(kind, "weak") || is(kex_proof(h->result, str(k, "name")), "failed"))
          continue;
        name = str(k, "name");
        break;
      }
      /* If nothing post-quantum works, name the first one that does. */
      for (const struct json *k = first; k != NULL && is(kex_proof(h->result, name), "failed"); k = json_next(k))
        name = str(k, "name");
      break;
    case IKE:
      if ((name = str(h->result, "key_exchange")) == NULL)
        break;
      put_text(f, name);
      for (const struct json *k = json_first(json_member(h->result, "additional_key_exchanges")); k != NULL; k = json_next(k))
        if (str(k, "name") != NULL) {
          fputs(" + ", f);
          put_text(f, str(k, "name"));
        }
      return;
    default: return;
  }
  if (name != NULL)
    put_text(f, name);
  else
    fputs("Not known", f);
}

/* A short title for a finding, or its text if it has none. */
static void put_finding_title(FILE *f, const struct json *finding) {
  const char *id = str(finding, "id"), *title = id != NULL ? pqc_finding_title(id) : NULL;
  if (title != NULL)
    put_text(f, title);
  else
    put_text(f, str(finding, "text"));
}

static const struct json *first_finding(const struct json *result, const char *severity) {
  for (const struct json *n = json_first(json_member(result, "findings")); n != NULL; n = json_next(n))
    if (is(str(n, "severity"), severity))
      return n;
  return NULL;
}

/* The worst of what a scan without a post-quantum assessment shows, or NULL. */
static const char *plain_problem(const struct json *host) {
  static const char *const old[] = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"};

  for (const struct json *n = json_first(json_member(host, "heartbleed")); n != NULL; n = json_next(n))
    if (json_true(json_member(n, "vulnerable")))
      return "Vulnerable to Heartbleed";
  for (size_t i = 0; i < COUNT(old); i++)
    if (json_true(json_member(json_member(host, "protocols"), old[i])))
      return "Accepts obsolete protocols";
  if (json_true(json_member(json_first(json_member(host, "certificates")), "expired")))
    return "The certificate has expired";
  return NULL;
}

static void put_main_problem(FILE *f, const struct host *h) {
  const struct json *finding = first_finding(h->result, "fail");
  const char *error = json_string(json_first(json_member(h->json, "errors")));

  if (finding == NULL && h->verdict != INCONCLUSIVE && h->verdict != UNREACHABLE)
    finding = first_finding(h->result, "warn");
  if (finding != NULL)
    put_finding_title(f, finding);
  else if (error != NULL)
    put_text(f, error);
  else if ((finding = first_finding(h->result, "warn")) != NULL)
    put_finding_title(f, finding);
  else if (h->verdict == INCONCLUSIVE || h->verdict == UNREACHABLE)
    fputs("No usable answer", f);
  else if (h->result == NULL && plain_problem(h->json) != NULL)
    fputs(plain_problem(h->json), f);
  else
    fputs(h->result != NULL ? "None" : "Not assessed", f);
}

/* Column headings.  put_row_start() and cell() repeat them for phones, where the head of a table is hidden. */
static void table_start(FILE *f, const char *caption, const char *const *columns, size_t n) {
  fputs("<table>", f);
  if (caption != NULL)
    fprintf(f, "<caption>%s</caption>", caption);
  fputs("<thead><tr>", f);
  for (size_t i = 0; i < n; i++)
    fprintf(f, "<th scope=\"col\">%s</th>", columns[i]);
  fputs("</tr></thead>\n<tbody>\n", f);
}

static void table_end(FILE *f) {
  fputs("</tbody></table>\n", f);
}

static void cell(FILE *f, const char *column) {
  fprintf(f, "</td><td data-label=\"%s\">", column);
}

/* The first cell names the row, and is closed by the next cell(). */
static void cell_after_head(FILE *f, const char *column) {
  fprintf(f, "</th><td data-label=\"%s\">", column);
}

/* ---- The top of the page ---- */

static void put_headline(FILE *f, const struct json *summary) {
  const struct json *verdicts = json_member(summary, "verdicts");
  long hosts = count_of(summary, "hosts"), unreachable = count_of(summary, "unreachable");
  long not_ready = count_of(verdicts, VERDICT[NOT_READY].id), inconclusive = count_of(verdicts, VERDICT[INCONCLUSIVE].id);
  long ready = 0;
  static const enum verdict with_kex[] = {ACTION_REQUIRED, KEX_READY, POST_QUANTUM};

  for (size_t i = 0; i < COUNT(with_kex); i++) {
    long n = count_of(verdicts, VERDICT[with_kex[i]].id);
    ready = n > 2000000000 - ready ? 2000000000 : ready + n; /* A long has 32 bits on Windows. */
  }
  fputs("<p class=\"lead\">", f);
  if (hosts == 0)
    fputs("No hosts were scanned", f);
  else if (hosts == 1 && unreachable > 0)
    fputs("The host could not be reached", f);
  else if (ready == 0 && not_ready == 0 && inconclusive == 0)
    fprintf(f, unreachable >= hosts ? "None of the %ld host%s could be reached" : "%ld host%s scanned, without a verdict on post-quantum readiness",
            hosts, plural(hosts));
  else if (hosts == 1)
    fputs(ready ? "The host has post-quantum key exchange" : not_ready ? "The host does not have post-quantum key exchange"
                                                          : "The scan of the host was inconclusive", f);
  else
    fprintf(f, "%ld of %ld hosts %s post-quantum key exchange", ready, hosts, ready == 1 ? "has" : "have");
  fputs("</p>\n", f);

  if (not_ready > 0)
    fprintf(f, "<p>Traffic to %ld host%s can be recorded today and decrypted once a large enough quantum computer exists.</p>\n", not_ready, plural(not_ready));
  if (unreachable > 0 && unreachable < hosts)
    fprintf(f, "<p>%ld host%s could not be reached, so nothing is known about %s.</p>\n", unreachable, plural(unreachable), unreachable == 1 ? "it" : "them");
  if (inconclusive > 0)
    fprintf(f, "<p>The scan of %ld host%s was inconclusive and should be repeated.</p>\n", inconclusive, plural(inconclusive));
}

/* A bar of how many hosts have each verdict, and the same in a table. */
static void put_verdicts(FILE *f, const struct json *summary) {
  static const char *const columns[] = {"Verdict", "Hosts", "Meaning"};
  const struct json *verdicts = json_member(summary, "verdicts");
  long n[VERDICTS], hosts = count_of(summary, "hosts");
  double total = 0, width = 0;

  for (int v = 0; v < VERDICTS; v++) {
    n[v] = v == NOT_ASSESSED ? 0 : v == UNREACHABLE ? count_of(summary, "unreachable") : count_of(verdicts, VERDICT[v].id);
    total += (double)n[v];
  }
  if ((double)hosts > total) {
    n[NOT_ASSESSED] = hosts - (long)total;
    total = (double)hosts;
  }
  if (total <= 0)
    return;

  /* Even one host in thousands gets a part that can be seen, so the parts may add up to a little over 1000. */
  for (int v = 0; v < VERDICTS; v++)
    if (n[v] > 0)
      width += 6 + 1000 * (double)n[v] / total;
  fprintf(f, "<svg class=\"bar\" viewBox=\"0 0 %d 10\" preserveAspectRatio=\"none\" aria-hidden=\"true\">", (int)width - 3);
  width = 0;
  for (int v = 0; v < VERDICTS; v++)
    if (n[v] > 0) {
      int w = (int)(1000 * (double)n[v] / total) + 3;
      fprintf(f, "<rect class=\"%s\" x=\"%d\" y=\"0\" width=\"%d\" height=\"10\"/>", VERDICT[v].id, (int)width, w);
      width += 6 + 1000 * (double)n[v] / total;
    }
  fputs("</svg>\n", f);

  table_start(f, NULL, columns, COUNT(columns));
  for (int v = 0; v < VERDICTS; v++) {
    if (n[v] == 0 && (v == UNREACHABLE || v == NOT_ASSESSED))
      continue;
    fputs("<tr><th scope=\"row\">", f);
    put_verdict(f, (enum verdict)v);
    cell_after_head(f, columns[1]);
    fprintf(f, "%ld", n[v]);
    cell(f, columns[2]);
    fprintf(f, "%s</td></tr>\n", VERDICT[v].meaning);
  }
  table_end(f);
}

static void put_severity(FILE *f, const char *severity) {
  static const char *const ids[] = {"fail", "warn", "info", "pass"}, *const labels[] = {"Fail", "Warning", "Info", "Pass"};
  for (size_t i = 0; i < COUNT(ids); i++)
    if (is(severity, ids[i])) {
      fprintf(f, "<span class=\"s %s\">%s</span>", ids[i], labels[i]);
      return;
    }
  fputs("<span class=\"s\">Other</span>", f);
}

static void put_top_fixes(FILE *f, const struct json *summary) {
  const struct json *fixes = json_member(summary, "top_fixes");

  if (json_first(fixes) == NULL)
    return;
  fputs("<h2 id=\"fixes\">What to fix first</h2>\n<ol class=\"fixes\">\n", f);
  for (const struct json *fix = json_first(fixes); fix != NULL; fix = json_next(fix)) {
    const struct json *example = json_first(json_member(fix, "examples"));
    long hosts = count_of(fix, "hosts"), shown = 0;

    fputs("<li><p><strong>", f);
    put_text(f, str(fix, "title") ? str(fix, "title") : str(fix, "id"));
    fputs("</strong></p>\n<p class=\"small\">", f);
    put_severity(f, str(fix, "severity"));
    fprintf(f, " on %ld host%s", hosts, plural(hosts));
    for (; example != NULL; example = json_next(example))
      if (json_string(example) != NULL) {
        fputs(shown++ ? ", <bdi>" : ": <bdi>", f);
        put_text(f, json_string(example));
        fputs("</bdi>", f);
      }
    if (shown > 0 && hosts > shown)
      fprintf(f, " and %ld more", hosts - shown);
    fputs("</p>\n", f);
    if (str(fix, "action")) {
      fputs("<p>", f);
      put_text(f, str(fix, "action"));
      fputs("</p>", f);
    }
    fputs("</li>\n", f);
  }
  fputs("</ol>\n", f);
}

/* ---- The comparison with an earlier run ---- */

static void put_compared_verdict(FILE *f, const struct json *host, const char *key) {
  const char *id = str(host, key);
  for (int v = 0; v < VERDICTS; v++)
    if (is(id, VERDICT[v].id)) {
      put_verdict(f, (enum verdict)v);
      return;
    }
  if (id != NULL)
    put_text(f, id);
  else
    fputs("No verdict", f);
}

static void put_comparison(FILE *f, const struct json *comparison) {
  static const char *const changes[] = {"regressed", "improved", "changed", "added", "removed", "unchanged"};
  static const char *const titles[] = {"Regressed", "Improved", "Other changes", "Added", "Removed"};
  static const char *const columns[] = {"Host", "Protocol", "Before", "Now", "Details"};
  static const struct label protocols[] = {{"tls", "TLS"}, {"ssh", "SSH"}, {"ike", "IKEv2"}};
  const struct json *hosts = json_member(comparison, "hosts");
  long n[COUNT(changes)] = {0};

  for (const struct json *h = json_first(hosts); h != NULL; h = json_next(h)) {
    size_t c = 0;
    while (c < COUNT(changes) && !is(str(h, "change"), changes[c]))
      c++;
    n[c < COUNT(changes) ? c : 2]++; /* An unknown change is still shown. */
  }
  fputs("<h2 id=\"changes\">Changes since the earlier scan</h2>\n", f);
  fprintf(f, "<p>%ld regressed, %ld improved, %ld changed in other ways, %ld added, %ld removed, %ld unchanged.</p>\n", n[0], n[1], n[2], n[3], n[4], n[5]);

  for (size_t c = 0; c < COUNT(titles); c++) {
    if (n[c] == 0)
      continue;
    fprintf(f, "<h3>%s (%ld)</h3>\n<div class=\"changes\">", titles[c], n[c]);
    table_start(f, NULL, columns, COUNT(columns));
    for (const struct json *h = json_first(hosts); h != NULL; h = json_next(h)) {
      size_t is_c = 0;
      while (is_c < COUNT(changes) && !is(str(h, "change"), changes[is_c]))
        is_c++;
      if ((is_c < COUNT(changes) ? is_c : 2) != c)
        continue;
      fputs("<tr><th scope=\"row\">", f);
      put_address(f, h);
      cell_after_head(f, columns[1]);
      PUT_LABEL(f, protocols, str(h, "protocol"));
      cell(f, columns[2]);
      if (c == 3)
        fputs("Not scanned", f);
      else
        put_compared_verdict(f, h, "before");
      cell(f, columns[3]);
      if (c == 4)
        fputs("Not scanned", f);
      else
        put_compared_verdict(f, h, "after");
      cell(f, columns[4]);
      const struct json *detail = json_first(json_member(h, "details"));
      if (detail != NULL) {
        fputs("<ul>", f);
        for (; detail != NULL; detail = json_next(detail)) {
          fputs("<li>", f);
          put_text(f, str(detail, "text"));
          fputs("</li>", f);
        }
        fputs("</ul>", f);
      }
      fputs("</td></tr>\n", f);
    }
    table_end(f);
    fputs("</div>\n", f);
  }
}

/* ---- The section of one host ---- */

static void fact_start(FILE *f, const char *name) {
  fprintf(f, "<dt>%s</dt><dd>", name);
}

static void fact(FILE *f, const char *name, const char *value) {
  if (value == NULL)
    return;
  fact_start(f, name);
  put_text(f, value);
  fputs("</dd>\n", f);
}

/* What a browser gets from one address, the origin server or QUIC. */
static void put_answer(FILE *f, const struct json *answer, const char *no_group) {
  if (str(answer, "ip")) {
    put_text(f, str(answer, "ip"));
    fputs(": ", f);
  }
  if (!json_true(json_member(answer, "answered")))
    fputs("no connection", f);
  else if (str(answer, "group"))
    put_text(f, str(answer, "group"));
  else
    fputs(no_group, f);
}

static void put_facts(FILE *f, const struct host *h) {
  static const struct {
    const char *key, *name;
  } ike[] = {{"encryption", "Encryption"}, {"prf", "PRF"}, {"integrity", "Integrity"}, {"key_exchange", "Key exchange"}};
  const struct json *r = h->result, *n;
  const char *sni = str(h->json, "sni");

  fputs("<dl class=\"facts\">\n", f);
  if (str(h->json, "started")) {
    fact_start(f, "Scanned");
    put_time(f, str(h->json, "started"));
    fputs("</dd>\n", f);
  }
  if (sni != NULL && !is(sni, str(h->json, "host")) && (h->protocol == TLS || h->protocol == PLAIN))
    fact(f, "Server name (SNI)", sni);
  fact(f, "Server", str(r, "server"));
  fact(f, "Platform", str(r, "platform"));
  if (h->protocol == SSH)
    fact(f, "Server", str(r, "banner"));

  if ((n = json_member(h->json, "protocols")) != NULL) {
    int any = 0;
    fact_start(f, "Protocols accepted");
    for (n = json_first(n); n != NULL; n = json_next(n))
      if (json_true(n) && json_key(n) != NULL) {
        fputs(any++ ? ", " : "", f);
        put_text(f, json_key(n));
      }
    fputs(any ? "</dd>\n" : "None</dd>\n", f);
  }

  fact(f, "Browsers negotiate", str(r, "browser_group"));
  for (n = h->protocol == TLS ? json_first(json_member(r, "addresses")) : NULL; n != NULL; n = json_next(n)) {
    fact_start(f, "At address");
    put_answer(f, n, "no TLSv1.3");
    fputs("</dd>\n", f);
  }
  if (h->protocol == TLS && (n = json_member(r, "origin")) != NULL) {
    fact_start(f, "Origin server");
    put_answer(f, n, "no TLSv1.3");
    fputs("</dd>\n", f);
  }
  if (h->protocol == TLS && (n = json_member(r, "quic")) != NULL) {
    fact_start(f, "HTTP/3 (QUIC)");
    put_answer(f, n, "group not known");
    fputs("</dd>\n", f);
  }

  if (h->protocol == IKE) {
    for (size_t i = 0; i < COUNT(ike); i++)
      fact(f, ike[i].name, str(r, ike[i].key));
    for (n = json_first(json_member(r, "additional_key_exchanges")); n != NULL; n = json_next(n)) {
      fact_start(f, "Additional key exchange");
      put_text(f, str(n, "name"));
      fputs("</dd>\n", f);
    }
    if (json_member(r, "intermediate") != NULL)
      fact(f, "IKE_INTERMEDIATE", json_true(json_member(r, "intermediate")) ? "Supported" : "Not announced");
  }
  fputs("</dl>\n", f);
}

/* Fail, warning, info, pass, and then any other severity. */
static void put_findings(FILE *f, const struct json *findings) {
  static const char *const order[] = {"fail", "warn", "info", "pass", NULL};

  if (json_first(findings) == NULL)
    return;
  fputs("<h4>Findings</h4>\n<ul class=\"findings\">\n", f);
  for (size_t i = 0; i < COUNT(order); i++)
    for (const struct json *n = json_first(findings); n != NULL; n = json_next(n)) {
      const char *severity = str(n, "severity");
      int known = 0;
      for (size_t k = 0; k + 1 < COUNT(order); k++)
        known |= is(severity, order[k]);
      if (order[i] != NULL ? !is(severity, order[i]) : known)
        continue;
      fputs("<li>", f);
      put_severity(f, severity);
      fputs("<div><p>", f);
      put_text(f, str(n, "text") ? str(n, "text") : str(n, "id"));
      fputs("</p>", f);
      if (str(n, "action")) {
        fputs("<p><strong>What to do:</strong> ", f);
        put_text(f, str(n, "action"));
        fputs("</p>", f);
      }
      if (str(n, "source")) {
        fputs("<p class=\"soft small\">Source: ", f);
        put_source(f, str(n, "source"));
        fputs("</p>", f);
      }
      fputs("</div></li>\n", f);
    }
  fputs("</ul>\n", f);
}

static void put_code(FILE *f, const char *text) {
  fputs("<pre tabindex=\"0\"><code>", f); /* It can scroll, so the keyboard must be able to reach it. */
  put_escaped(f, text, 1);
  fputs("</code></pre>\n", f);
}

static void put_fixes(FILE *f, const struct json *fixes) {
  if (json_first(fixes) == NULL)
    return;
  fputs("<h4>Configuration that fixes this</h4>\n", f);
  for (const struct json *n = json_first(fixes); n != NULL; n = json_next(n)) {
    int any = 0;
    fputs("<p><strong>", f);
    put_text(f, str(n, "software") ? str(n, "software") : "Server");
    fputs("</strong>", f);
    if (str(n, "file")) {
      fputs(", in <code>", f);
      put_text(f, str(n, "file"));
      fputs("</code>", f);
    }
    for (const struct json *id = json_first(json_member(n, "findings")); id != NULL; id = json_next(id)) {
      const char *s = json_string(id), *title = s != NULL ? pqc_finding_title(s) : NULL;
      if (s == NULL)
        continue;
      fputs(any++ ? "; " : "<br><span class=\"soft small\">For: ", f);
      put_text(f, title != NULL ? title : s);
    }
    fputs(any ? "</span></p>\n" : "</p>\n", f);
    if (str(n, "requires")) {
      fputs("<p>Needs: ", f);
      put_text(f, str(n, "requires"));
      fputs("</p>\n", f);
    }
    if (str(n, "config"))
      put_code(f, str(n, "config"));
    if (str(n, "check")) {
      fputs("<p>To check it:</p>\n", f);
      put_code(f, str(n, "check"));
    }
    if (str(n, "source")) {
      fputs("<p class=\"soft small\">Source: ", f);
      put_source(f, str(n, "source"));
      fputs("</p>\n", f);
    }
  }
}

/* Algorithms, which are either names or objects with a name and a kind. */
static void put_algorithms(FILE *f, const char *title, const struct json *list) {
  if (json_first(list) == NULL)
    return;
  fprintf(f, "<h4>%s</h4>\n<ul class=\"algs\">\n", title);
  for (const struct json *n = json_first(list); n != NULL; n = json_next(n)) {
    const char *name = json_string(n) ? json_string(n) : str(n, "name"), *kind = str(n, "kind");
    if (name == NULL)
      continue;
    fputs("<li><code>", f);
    put_text(f, name);
    fputs("</code>", f);
    if (kind != NULL) {
      fputs(" <span class=\"soft small\">", f);
      PUT_LABEL(f, KINDS, kind);
      fputs("</span>", f);
    }
    fputs("</li>\n", f);
  }
  fputs("</ul>\n", f);
}

static const char *const PROOF_COLUMNS[] = {"Algorithm", "Result", "Details"};

static void put_proof(FILE *f, const struct json *proof, const char *key) {
  const char *host_key = str(proof, "host_key"), *error = str(proof, "error");
  if (proof == NULL)
    return;
  fputs("<tr><th scope=\"row\"><code>", f);
  put_text(f, str(proof, key));
  fputs("</code>", f);
  cell_after_head(f, PROOF_COLUMNS[1]);
  PUT_LABEL(f, PROOFS, str(proof, "result"));
  cell(f, PROOF_COLUMNS[2]);
  if (error != NULL)
    put_text(f, error);
  else if (host_key != NULL && !is(key, "host_key")) {
    fputs("Signed by the ", f);
    put_text(f, host_key);
    fputs(" host key", f);
  }
  fputs("</td></tr>\n", f);
}

static void put_proofs(FILE *f, const struct json *result) {
  const struct json *ssh = json_first(json_member(result, "kex_proofs")), *host_key = json_member(result, "host_key_proof");
  const struct json *ike = json_member(result, "kex_proof");

  if (ssh == NULL && host_key == NULL && ike == NULL)
    return;
  fputs("<h4>Tested with a complete exchange</h4>\n", f);
  table_start(f, NULL, PROOF_COLUMNS, COUNT(PROOF_COLUMNS));
  for (; ssh != NULL; ssh = json_next(ssh))
    put_proof(f, ssh, "kex");
  put_proof(f, host_key, "host_key");
  put_proof(f, ike, "kex");
  table_end(f);
}

static void put_share_checks(FILE *f, const struct json *checks) {
  static const char *const columns[] = {"Key share", "Reply", "TLS alert"};
  if (json_first(checks) == NULL)
    return;
  fputs("<h4>Malformed hybrid key shares</h4>\n", f);
  table_start(f, "A correct server refuses each of these.", columns, COUNT(columns));
  for (const struct json *n = json_first(checks); n != NULL; n = json_next(n)) {
    fputs("<tr><th scope=\"row\">", f);
    PUT_LABEL(f, SHARES, str(n, "case"));
    cell_after_head(f, columns[1]);
    PUT_LABEL(f, REPLIES, str(n, "reply"));
    cell(f, columns[2]);
    put_text(f, str(n, "alert") ? str(n, "alert") : "None");
    fputs("</td></tr>\n", f);
  }
  table_end(f);
}

static void put_chains(FILE *f, const struct json *chains) {
  static const char *const columns[] = {"Certificate", "Key", "Signed with"};
  for (const struct json *chain = json_first(chains); chain != NULL; chain = json_next(chain)) {
    fputs("<h4>Certificate chain", f);
    if (str(chain, "client")) {
      fputs(" for ", f);
      put_text(f, str(chain, "client"));
    }
    fputs("</h4>\n<p>", f);
    if (str(chain, "verify_error")) {
      fputs("Does not verify: ", f);
      put_text(f, str(chain, "verify_error"));
      fputs(". ", f);
    }
    fputs(json_true(json_member(chain, "trusted")) ? "It ends in a root that the scanning computer trusts.</p>\n"
                                                   : "The scanning computer does not trust it, so it is shown as the server sent it.</p>\n", f);
    if (json_first(json_member(chain, "certificates")) == NULL)
      continue;
    table_start(f, NULL, columns, COUNT(columns));
    for (const struct json *n = json_first(json_member(chain, "certificates")); n != NULL; n = json_next(n)) {
      fputs("<tr><th scope=\"row\">", f);
      put_text(f, str(n, "subject") ? str(n, "subject") : "(no subject)");
      cell_after_head(f, columns[1]);
      put_text(f, str(n, "key"));
      cell(f, columns[2]);
      put_text(f, str(n, "signature"));
      fputs("</td></tr>\n", f);
    }
    table_end(f);
  }
}

static void put_guidance(FILE *f, const struct json *pqc) {
  static const char *const columns[] = {"Guidance", "Met", "What is missing"}, *const due[] = {"Requirement", "Due", "Status"};
  const struct json *profiles = json_member(pqc, "profiles"), *policy = json_member(pqc, "policy"), *n = json_first(profiles);

  if (n != NULL) {
    fputs("<h4>Meets published guidance</h4>\n", f);
    table_start(f, NULL, columns, COUNT(columns));
    for (; n != NULL; n = json_next(n)) {
      fputs("<tr><th scope=\"row\">", f);
      put_text(f, str(n, "name") ? str(n, "name") : json_key(n));
      cell_after_head(f, columns[1]);
      PUT_LABEL(f, MET, str(n, "met"));
      cell(f, columns[2]);
      put_text(f, str(n, "missing") ? str(n, "missing") : is(str(n, "met"), "yes") ? "Nothing" : "");
      fputs("</td></tr>\n", f);
    }
    table_end(f);
  }

  if ((n = json_first(json_member(policy, "requirements"))) == NULL)
    return;
  fputs("<h4>Deadlines", f);
  if (str(policy, "name")) {
    fputs(" of ", f);
    put_text(f, str(policy, "name"));
  }
  fputs("</h4>\n", f);
  table_start(f, NULL, due, COUNT(due));
  for (; n != NULL; n = json_next(n)) {
    const char *profile = str(n, "profile"), *name = str(json_member(profiles, profile), "name"), *status = str(n, "status");
    const struct json *left = json_member(n, "days_left");
    long days = json_int(left, 0);
    unsigned long late = 0ul - (unsigned long)days; /* Negating the smallest long would overflow. */
    fputs("<tr><th scope=\"row\">", f);
    put_text(f, name != NULL ? name : profile);
    cell_after_head(f, due[1]);
    put_text(f, str(n, "when"));
    cell(f, due[2]);
    PUT_LABEL(f, DUE, status);
    if (left != NULL && is(status, "due") && days > 0)
      fprintf(f, ", %ld day%s left", days, plural(days));
    else if (left != NULL && is(status, "overdue") && days < 0)
      fprintf(f, " by %lu day%s", late, late == 1 ? "" : "s");
    fputs("</td></tr>\n", f);
  }
  table_end(f);
  if (is_safe_url(str(policy, "source") ? str(policy, "source") : "")) {
    fputs("<p class=\"soft small\">Source: ", f);
    put_source(f, str(policy, "source"));
    fputs("</p>\n", f);
  }
}

/* A scan without a post-quantum assessment: the cipher suites, groups and certificates, briefly. */
static void put_plain_scan(FILE *f, const struct json *host) {
  static const char *const suites[] = {"Cipher suite", "Protocol", "Strength"};
  static const char *const certs[] = {"Certificate", "Issued by", "Key", "Valid until"};
  const struct json *n;

  for (n = json_first(json_member(host, "heartbleed")); n != NULL; n = json_next(n))
    if (json_true(json_member(n, "vulnerable"))) {
      fputs("<p><span class=\"s fail\">Vulnerable to Heartbleed</span> over ", f);
      put_text(f, str(n, "protocol"));
      fputs("</p>\n", f);
    }
  if ((n = json_first(json_member(host, "ciphers"))) != NULL) {
    fputs("<h4>Cipher suites</h4>\n", f);
    table_start(f, NULL, suites, COUNT(suites));
    for (; n != NULL; n = json_next(n)) {
      long bits = count_of(n, "bits");
      fputs("<tr><th scope=\"row\"><code>", f);
      put_text(f, str(n, "name"));
      fputs("</code>", f);
      cell_after_head(f, suites[1]);
      put_text(f, str(n, "protocol"));
      fputs(is(str(n, "status"), "preferred") ? " (preferred)" : "", f);
      cell(f, suites[2]);
      put_text(f, str(n, "strength"));
      if (bits > 0)
        fprintf(f, ", %ld bits", bits);
      fputs("</td></tr>\n", f);
    }
    table_end(f);
  }
  if ((n = json_first(json_member(host, "groups"))) != NULL) {
    fputs("<h4>Key exchange groups</h4>\n<ul class=\"algs\">\n", f);
    for (; n != NULL; n = json_next(n)) {
      fputs("<li><code>", f);
      put_text(f, str(n, "name"));
      fputs("</code> <span class=\"soft small\">", f);
      put_text(f, str(n, "protocol"));
      fputs("</span></li>\n", f);
    }
    fputs("</ul>\n", f);
  }
  if ((n = json_first(json_member(host, "certificates"))) != NULL) {
    fputs("<h4>Certificates</h4>\n", f);
    table_start(f, NULL, certs, COUNT(certs));
    for (; n != NULL; n = json_next(n)) {
      const struct json *key = json_member(n, "key");
      /* Not the common name: it may hold a NUL byte, which a C string can't show.  The subject has those escaped. */
      fputs("<tr><th scope=\"row\">", f);
      put_text(f, str(n, "subject") ? str(n, "subject") : "(no subject)");
      cell_after_head(f, certs[1]);
      put_text(f, str(n, "issuer"));
      cell(f, certs[2]);
      put_text(f, str(key, "type"));
      fputc(' ', f);
      if (str(key, "curve"))
        put_text(f, str(key, "curve"));
      else if (count_of(key, "bits") > 0)
        fprintf(f, "%ld", count_of(key, "bits"));
      cell(f, certs[3]);
      put_time(f, str(n, "not_after"));
      fputs(json_true(json_member(n, "expired")) ? " <span class=\"s fail\">Expired</span>" : "", f);
      fputs("</td></tr>\n", f);
    }
    table_end(f);
  }
}

/* The anchor comes from the host's place in the results, never from its name. */
static void put_host(FILE *f, const struct host *h, long index, int open) {
  const struct json *errors = json_first(json_member(h->json, "errors"));

  fprintf(f, "<section class=\"host\" id=\"host-%ld\"><details%s><summary><h3>", index, open ? " open" : "");
  put_address(f, h->json);
  fputs("</h3> <span class=\"soft\">", f);
  put_protocol(f, h);
  fputs("</span> ", f);
  put_verdict(f, h->verdict);
  fputs("</summary>\n<div class=\"body\">\n", f);

  /* For TLS the summary only repeats the verdict; for the others it says more than the general meaning. */
  fputs("<p>", f);
  if (h->verdict != UNREACHABLE && (h->protocol == SSH || h->protocol == IKE) && str(h->result, "summary"))
    put_text(f, str(h->result, "summary"));
  else
    fputs(VERDICT[h->verdict].meaning, f);
  fputs("</p>\n", f);
  if (errors != NULL) {
    fputs("<h4>Errors</h4>\n<ul>\n", f);
    for (; errors != NULL; errors = json_next(errors))
      if (json_string(errors) != NULL) {
        fputs("<li>", f);
        put_text(f, json_string(errors));
        fputs("</li>\n", f);
      }
    fputs("</ul>\n", f);
  }
  put_facts(f, h);
  put_findings(f, json_member(h->result, "findings"));
  put_fixes(f, json_member(h->json, "fixes"));
  if (h->protocol == TLS) {
    put_algorithms(f, "Key exchange groups accepted", json_member(h->result, "groups"));
    put_share_checks(f, json_member(h->result, "share_checks"));
    put_chains(f, json_member(h->result, "chains"));
    put_guidance(f, h->result);
  } else if (h->protocol == SSH) {
    put_algorithms(f, "Key exchange methods offered", json_member(h->result, "key_exchange"));
    put_proofs(f, h->result);
    put_algorithms(f, "Host key types offered", json_member(h->result, "host_keys"));
    put_algorithms(f, "Ciphers offered", json_member(h->result, "ciphers"));
    put_algorithms(f, "MACs offered", json_member(h->result, "macs"));
  } else if (h->protocol == IKE)
    put_proofs(f, h->result);
  else
    put_plain_scan(f, h->json);
  fputs("<p class=\"back small\"><a href=\"#hosts\">Back to all hosts</a></p>\n</div></details></section>\n", f);
}

void report_write_html(FILE *f, const struct json *results, const struct json *summary, const struct json *comparison,
                       const char *version, const char *timestamp) {
  static const char *const columns[] = {"Host", "Protocol", "Verdict", "Key exchange", "Main problem"};
  long hosts = 0, index;

  for (const struct json *n = json_first(results); n != NULL; n = json_next(n))
    hosts++;

  fputs("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'sha256-" STYLE_HASH "'; base-uri 'none'; form-action 'none'\">\n"
        "<meta name=\"referrer\" content=\"no-referrer\">\n<meta name=\"robots\" content=\"noindex\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"color-scheme\" content=\"light dark\">\n"
        "<title>Post-quantum readiness report</title>\n<style>", f);
  fputs(STYLE, f);
  fputs("</style>\n</head>\n<body>\n<header>\n<h1>Post-quantum readiness report</h1>\n", f);
  put_headline(f, summary);
  fputs("<p class=\"soft small\">Made on ", f);
  if (timestamp != NULL)
    put_time(f, timestamp);
  else
    fputs("an unknown date", f);
  fputs(" with sslscan-pqc ", f);
  put_text(f, version);
  fputs("</p>\n<nav aria-label=\"Contents\"><ul>", f);
  if (json_first(json_member(summary, "top_fixes")) != NULL)
    fputs("<li><a href=\"#fixes\">What to fix first</a></li>", f);
  if (comparison != NULL)
    fputs("<li><a href=\"#changes\">Changes</a></li>", f);
  fputs("<li><a href=\"#hosts\">All hosts</a></li><li><a href=\"#details\">Details</a></li></ul></nav>\n</header>\n<main>\n", f);

  put_verdicts(f, summary);
  put_top_fixes(f, summary);
  if (comparison != NULL)
    put_comparison(f, comparison);

  fputs("<h2 id=\"hosts\">All hosts</h2>\n", f);
  if (hosts == 0)
    fputs("<p>There are no results.</p>\n", f);
  else {
    table_start(f, "Most urgent first. Each host links to its details.", columns, COUNT(columns));
    for (int v = 0; v < VERDICTS; v++) {
      index = 0;
      for (const struct json *n = json_first(results); n != NULL; n = json_next(n)) {
        struct host h = read_host(n);
        index++;
        if ((int)h.verdict != v)
          continue;
        fprintf(f, "<tr><th scope=\"row\"><a href=\"#host-%ld\">", index);
        put_address(f, n);
        fputs("</a>", f);
        cell_after_head(f, columns[1]);
        put_protocol(f, &h);
        cell(f, columns[2]);
        put_verdict(f, h.verdict);
        cell(f, columns[3]);
        put_key_exchange(f, &h);
        cell(f, columns[4]);
        put_main_problem(f, &h);
        fputs("</td></tr>\n", f);
      }
    }
    table_end(f);
  }

  fputs("<h2 id=\"details\">Details</h2>\n", f);
  if (hosts == 0)
    fputs("<p>There are no results.</p>\n", f);
  for (int v = 0; v < VERDICTS; v++) {
    index = 0;
    for (const struct json *n = json_first(results); n != NULL; n = json_next(n)) {
      struct host h = read_host(n);
      index++;
      if ((int)h.verdict == v)
        put_host(f, &h, index, hosts <= OPEN_HOSTS);
    }
  }
  fputs("</main>\n<footer><p>This report shows what the servers answered when they were scanned. It can't show what they do for other clients, or "
        "whether their software is validated.</p></footer>\n</body>\n</html>\n", f);
}
