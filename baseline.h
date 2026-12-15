/*
 * Compares the results of this run with those of an earlier one, read from a
 * file that --json wrote.
 */
#ifndef BASELINE_H
#define BASELINE_H

#include <stddef.h>
#include <stdio.h>

struct json;

/* Reads and checks an earlier --json file: a document with "format": 1 and a "results" array.  The file is
   untrusted.  Returns it, to be freed with json_free(), or NULL with the reason in err. */
struct json *baseline_load(const char *path, char *err, size_t err_len);

/*
 * Compares two "results" arrays.  Hosts are matched by host, port, SNI name and protocol (TLS, SSH, IKEv2).
 * Returns a new object, which the caller frees:
 *   {"regressions": <int>, "improvements": <int>, "unchanged": <int>,   hosts
 *    "hosts": [{"host", "port", "protocol": "tls"|"ssh"|"ike",
 *               "change": "regressed"|"improved"|"changed"|"added"|"removed"|"unchanged",
 *               "before": <verdict or null>, "after": <verdict or null>,
 *               "details": [{"kind": "regressed"|"improved"|"changed", "text": "..."}]}]}
 */
struct json *baseline_compare(const struct json *before, const struct json *after);

/* Prints a comparison for people.  Text in it may come from servers or from the file. */
void baseline_print(FILE *f, const struct json *comparison, int colour);

#endif
