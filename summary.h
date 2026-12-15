/* Sums up the results of many hosts: how many are ready, and what to fix first. */
#ifndef SUMMARY_H
#define SUMMARY_H

#include <stdio.h>

struct json;

/*
 * 'results' is the JSON "results" array.  Returns a new object, which the caller frees:
 *   {"hosts": <int>, "unreachable": <int>, "assessed": <int>,
 *    "verdicts": {"not-ready": <int>, "action-required": <int>, "key-exchange-ready": <int>,
 *                 "post-quantum": <int>, "inconclusive": <int>},
 *    "protocols": {"tls": <int>, "ssh": <int>, "ike": <int>},
 *    "top_fixes": [{"id", "severity": "fail"|"warn", "title", "action": <string or null>,
 *                   "hosts": <int>, "examples": ["host:port", ...at most 5]}]}   most urgent first, at most 10
 */
struct json *summary_build(const struct json *results);

void summary_print(FILE *f, const struct json *summary, int colour);

#endif
