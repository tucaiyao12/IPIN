/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) */
#include "ipin_core.h"
#include "ed25519.h"
#include "ge.h"
#include <string.h>
static const char B32[] = "abcdefghijklmnopqrstuvwxyz234567";
static void id_encode(const unsigned char pub[32], char *out) {
  int i, bits = 0, o = 0;
  unsigned val = 0;
  const char *p = "ipin1";
  while (*p) out[o++] = *p++;
  for (i = 0; i < 32; i++) {
    val = (val << 8) | pub[i]; bits += 8;
    while (bits >= 5) { bits -= 5; out[o++] = B32[(val >> bits) & 31]; }
    val &= bits ? ((1u << bits) - 1) : 0; /* keep val small: no overflow */
  }
  if (bits > 0) out[o++] = B32[(val << (5 - bits)) & 31];
  out[o] = 0;
}
/* Canonical ids only: exactly "ipin1" + 52 base32 chars, padding bits
   zero. 52*5=260 bits carry a 256-bit key, so without this check 16
   different id strings (and any overlong string) decode to the same
   public key: one identity could alias itself past string-keyed
   registries, permission maps and dedup (audit 2026-12-26). */
static int id_decode(const char *s, unsigned char pub[32]) {
  int i, bits = 0, o = 0;
  unsigned val = 0;
  char canon[58];
  if (strlen(s) != 57 || strncmp(s, "ipin1", 5) != 0) return 0;
  s += 5;
  for (i = 0; i < 52; i++) {
    const char *q = strchr(B32, s[i]);
    if (!q) return 0;
    val = (val << 5) | (unsigned)(q - B32); bits += 5;
    if (bits >= 8) { bits -= 8; pub[o++] = (val >> bits) & 255; }
    val &= bits ? ((1u << bits) - 1) : 0;
  }
  if (o != 32) return 0;
  id_encode(pub, canon);
  if (strcmp(canon, s - 5) != 0) return 0; /* nonzero padding bits */
  /* An id is a public key, not any 32 bytes: reject non-curve,
     non-canonical (y>=p / negative zero, in ge decode) and
     small-order encodings so fake ids cannot occupy registries
     or alias a real identity. */
  { ge_p3 A; ge_p2 p; ge_p1p1 t; unsigned char enc[32]; int i, is_id;
    if (ge_frombytes_negate_vartime(&A, pub) != 0) return 0;
    ge_p3_to_p2(&p, &A);
    for (i = 0; i < 3; i++) {
      ge_p2_dbl(&t, &p); ge_p1p1_to_p2(&p, &t);
    }
    ge_tobytes(enc, &p);
    is_id = (enc[0] == 1);
    for (i = 1; i < 32; i++) is_id &= (enc[i] == 0);
    if (is_id) return 0;
  }
  return 1;
}
int ipin_identity_from_seed(const unsigned char seed[32], ipin_identity *out) {
  int i; unsigned char d = 0;
  if (!out) return 0;
  memset(out, 0, sizeof *out); /* fail closed: no half identity */
  if (!seed) return 0;
  for (i = 0; i < 32; i++) d |= seed[i];
  if (!d) return 0; /* all-zero seed = broken RNG / uninitialized
                       buffer, never a real identity (audit P5) */
  ed25519_create_keypair(out->pub, out->priv, seed);
  id_encode(out->pub, out->id);
  return 1;
}
int ipin_pub_from_id(const char *id_str, unsigned char pub[32]) {
  if (!id_str || !pub) return 0;
  return id_decode(id_str, pub);
}
int ipin_sign(const ipin_identity *id, const unsigned char *msg, size_t len,
              unsigned char sig[64]) {
  unsigned char pub_from_id[32], pub_from_priv[32];
  ge_p3 A;
  if (!id || !sig || (len && !msg)) return 0;
  /* id is a fixed-size field: a corrupt/unterminated id must not
     make id_decode's strlen read past the struct */
  { const char *z = memchr(id->id, 0, IPIN_ID_MAX);
    if (!z || z - id->id != 57) return 0; }
  /* pub/priv/id must agree: a mismatched identity struct must not
     produce signatures under one key while claiming another id.
     priv[0..32) is the clamped scalar from keypair creation. */
  if (!id_decode(id->id, pub_from_id)) return 0;
  if (memcmp(pub_from_id, id->pub, 32)) return 0;
  ge_scalarmult_base(&A, id->priv);
  ge_p3_tobytes(pub_from_priv, &A);
  if (memcmp(pub_from_priv, id->pub, 32)) return 0;
  ed25519_sign(sig, msg, len, id->pub, id->priv);
  return 1;
}
int ipin_verify_id(const char *id_str, const unsigned char *msg, size_t len,
                   const unsigned char sig[64]) {
  unsigned char pub[32];
  if (!id_str || !sig || (len && !msg) || !id_decode(id_str, pub)) return 0;
  return ed25519_verify(sig, msg, len, pub);
}
