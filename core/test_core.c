#include "ipin_core.h"
#include <stdio.h>
#include <string.h>
int main(void) {
  unsigned char seed[32]; int i;
  ipin_identity a, b;
  unsigned char sig[64];
  const char *msg = "challenge-12345";
  for (i = 0; i < 32; i++) seed[i] = (unsigned char)(i * 7 + 1);
  ipin_identity_from_seed(seed, &a);
  ipin_identity_from_seed(seed, &b);
  printf("id: %s\n", a.id);
  printf("same seed same id: %s\n", strcmp(a.id, b.id) == 0 ? "yes" : "NO");
  ipin_sign(&a, (const unsigned char *)msg, strlen(msg), sig);
  printf("verify real: %d\n", ipin_verify_id(a.id, (const unsigned char *)msg, strlen(msg), sig));
  printf("verify fake msg: %d\n", ipin_verify_id(a.id, (const unsigned char *)"other", 5, sig));
  { unsigned char pub[32];
    if (ipin_pub_from_id("ipin1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", pub)) return 1;
    if (ipin_pub_from_id("ipin15x7777777777777777777777777777777777777777777777757q", pub)) return 1;
    printf("fake/non-canonical id rejected: yes\n"); }
  return 0;
}
