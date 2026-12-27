/* Size-measurement harness only (not shipped firmware): references the
 * full mini surface incl. capability serving so --gc-sections keeps it.
 * snprintf/strtol are provided by the platform libc on real targets
 * (newlib-nano / ESP-IDF); stubbed here so the number is mini+core only. */
#include "ipin_mini.h"
#include <stddef.h>
int snprintf(char *s, size_t n, const char *f, ...) {
  (void)s; (void)n; (void)f; return 0;
}
long strtol(const char *s, char **e, int b) {
  (void)s; (void)e; (void)b; return 0;
}
static ipin_mini m;
int main(void) {
  ipin_mini_init(&m, 0, "x");
  ipin_mini_add_cap(&m, "status", 2, "s");
  ipin_mini_add_cap(&m, "light.sim", 3, "l");
  ipin_mini_set_owner(&m, "ipin1x");
  ipin_mini_set_l3_enabled(&m, "light.sim", 1);
  return ipin_mini_run(&m, "h", 1, "t\tv\n", 1, 1000);
}
