/* Fuzzes the parser of nmap results, and checks that only valid hosts and ports come out of it.  See 'make fuzz'. */
#include "../targets.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct target_list list;
  char err[160];

  for (int i = 0; i < 4; i++) {
    const struct target_options options = {(enum target_protocol)(i % 3), i == 1 || i == 2, i == 3};
    err[0] = '\0';
    if (!targets_parse_nmap((const char *)data, size, &options, &list, err, sizeof(err))) {
      if (err[0] == '\0' || list.count != 0 || list.items != NULL)
        abort();
      continue;
    }
    for (size_t t = 0; t < list.count; t++) {
      const struct target *target = &list.items[t];
      if (target->fatal || target->port < 1 || target->port > 65535 || (target->host == NULL) == (target->problem == NULL))
        abort();
      if (target->host != NULL && !targets_valid_host(target->host))
        abort();
      for (const char *c = target->problem; c != NULL && *c; c++)
        if (*c < 0x20 || *c > 0x7e)
          abort();
      if (options.only && target->protocol != options.protocol)
        abort();
    }
    targets_free(&list);
  }

  /* The lines of a --targets file are the user's own, but must not break anything either. */
  FILE *f = size > 0 ? fmemopen((void *)(uintptr_t)data, size, "r") : NULL;
  if (f != NULL) {
    const struct target_options options = {TARGET_TLS, 0, size & 1};
    targets_read(f, &options, &list);
    for (size_t t = 0; t < list.count; t++)
      if ((list.items[t].host == NULL) == (list.items[t].problem == NULL))
        abort();
    targets_free(&list);
    fclose(f);
  }
  return 0;
}
