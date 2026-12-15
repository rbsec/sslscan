/* Turns findings into configuration to paste: nginx, Apache, HAProxy, OpenSSH and others. */
#ifndef FIXES_H
#define FIXES_H

#include <stdio.h>

struct json;

/*
 * 'host' is one entry of the JSON "results" array.  Adds to it, when something can be fixed in configuration:
 *   "fixes": [{"software": "nginx", "findings": ["<finding id>", ...], "file": "...", "config": "...",
 *              "requires": <string or null>, "check": <string or null>, "source": "<URL>"}]
 * Only snippets for the detected server software are added, or those of all common ones if it isn't known.
 */
void fixes_add(struct json *host);

void fixes_print(FILE *f, const struct json *host, int colour);

#endif
