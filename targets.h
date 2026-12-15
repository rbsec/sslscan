/*
 * The list of servers to scan, from a --targets file or the results of nmap.
 */
#ifndef TARGETS_H
#define TARGETS_H

#include <stddef.h>
#include <stdio.h>

enum target_protocol { TARGET_TLS, TARGET_SSH, TARGET_IKE };

struct target {
  enum target_protocol protocol;
  char *host;    /* IPv6 addresses have no brackets.  NULL if there is a problem. */
  int port;
  char *problem; /* An error to report instead of scanning, or NULL. */
  int fatal;     /* The scan must stop at this problem.  It is always the last entry. */
};

struct target_options {
  enum target_protocol protocol; /* --ssh or --ike: the protocol of lines without a prefix, and the only one to take from nmap. */
  int only;                      /* Set if 'protocol' came from --ssh or --ike. */
  int starttls;                  /* --rdp or STARTTLS was given, which SSH and IKEv2 targets can't have. */
};

struct target_list {
  struct target *items;
  size_t count, size;
  /* For nmap only: open ports that were taken, per protocol; left out, as they aren't a protocol sslscan can test
     from the start of the connection; left out because there was no valid name or address; and listed twice. */
  size_t used[3], skipped, invalid, duplicates;
  int incomplete;                /* The file ends early, so ports may be missing. */
};

/* Reads a --targets file: [https://|ssh://|ike://]host[:port] lines.  Stops at a line with an invalid port. */
void targets_read(FILE *f, const struct target_options *options, struct target_list *list);

/* Reads what nmap wrote with -oX or -oG.  The text is untrusted.  Returns 0, with the reason in err and an empty
   list, if it isn't such a result. */
#define TARGETS_MAX_FILE ((size_t)256 * 1024 * 1024)
int targets_parse_nmap(const char *text, size_t len, const struct target_options *options, struct target_list *list,
                       char *err, size_t err_len);
/* The same for a file of at most TARGETS_MAX_FILE bytes. */
int targets_read_nmap(FILE *f, const struct target_options *options, struct target_list *list, char *err, size_t err_len);

/* Whether this is a host name (letters, digits, '.', '-' and '_') or an IP address, and so safe to print and resolve. */
int targets_valid_host(const char *host);
int targets_valid_ipv6(const char *address);

void targets_free(struct target_list *list);

#endif
