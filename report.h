/* Writes the results as one HTML file that needs nothing else: no scripts, and nothing loaded from elsewhere. */
#ifndef REPORT_H
#define REPORT_H

#include <stdio.h>

struct json;

/* 'comparison' is what baseline_compare() returned, or NULL.  'timestamp' is an ISO 8601 UTC time. */
void report_write_html(FILE *f, const struct json *results, const struct json *summary, const struct json *comparison,
                       const char *version, const char *timestamp);

#endif
