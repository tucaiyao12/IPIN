/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) */
#ifndef IPIN_CORE_H
#define IPIN_CORE_H
#include <stddef.h>
/* IPIN native core: pure computation, no OS calls.
   Platform layer feeds randomness, network bytes, file bytes. */
#define IPIN_VERSION "IPIN 0.2 by Tu Caiyao Ciallo~(∠・ω< )"
#define IPIN_SEED_LEN 32
#define IPIN_PUB_LEN 32
#define IPIN_PRIV_LEN 64
#define IPIN_SIG_LEN 64
#define IPIN_ID_MAX 64
typedef struct {
  unsigned char pub[IPIN_PUB_LEN];
  unsigned char priv[IPIN_PRIV_LEN];
  char id[IPIN_ID_MAX];
} ipin_identity;
/* seed: 32 random bytes from platform. Same seed -> same identity forever. */
int ipin_identity_from_seed(const unsigned char seed[IPIN_SEED_LEN], ipin_identity *out);
int ipin_sign(const ipin_identity *id, const unsigned char *msg, size_t len,
              unsigned char sig[IPIN_SIG_LEN]);
/* extract public key from id string; 1=ok 0=bad id */
int ipin_pub_from_id(const char *id_str, unsigned char pub[IPIN_PUB_LEN]);
/* verify by public key extracted from id string; 1=valid 0=invalid */
int ipin_verify_id(const char *id_str, const unsigned char *msg, size_t len,
                   const unsigned char sig[IPIN_SIG_LEN]);
#endif
