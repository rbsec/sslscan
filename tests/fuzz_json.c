/* Fuzzes the JSON parser, and checks that what it accepts survives being written and read again.  See 'make fuzz'. */
#include "../json.h"

#include <stdint.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char err[128];
  struct json *node = json_parse((const char *)data, size, err, sizeof(err));
  if (node != NULL) {
    FILE *f = tmpfile();
    if (f != NULL) {
      json_write(f, node, 0);
      rewind(f);
      struct json *again = json_read(f, err, sizeof(err));
      if (again == NULL)
        abort();
      json_free(again);
      fclose(f);
    }
    json_free(node);
  }
  return 0;
}
