/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) -- malformed-input probe.
   Isolated, deterministic, no network/seed files: fixed test seeds
   only. Build with ASan/UBSan:
     gcc -std=c99 -g -O1 -fsanitize=address,undefined \
       -fno-sanitize-recover=all test_malformed_fuzz.c \
       ipin_core.c ipin_proto.c ipin_cap.c ipin_join.c ipin_store.c \
       ipin_index.c ipin_keys.c fe.c ge.c sc.c sha512.c add_scalar.c \
       key_exchange.c keypair.c seed.c sign.c verify.c -o /tmp/probe
   Sections (argv[1], default all): frame pack enc cert store cap
   keys aead index fuzz compat. Exact-size heap buffers are used
   for truncation cases so a 1-byte over-read is caught by ASan.
   Invariant: malformed input is refused (0/-1), never crashes,
   never verifies; valid old frames and signed unknown types keep
   their frozen semantics (FREEZE.md). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "ipin_core.h"
#include "ipin_proto.h"
#include "ipin_cap.h"
#include "ipin_join.h"
#include "ipin_store.h"
#include "ipin_index.h"
#include "ipin_keys.h"

static int checks, fails;
#define CHECK(name, cond) do { checks++; \
  if (!(cond)) { fails++; printf("FAIL %s (line %d)\n", name, __LINE__); } \
} while (0)

static unsigned long long rng_state = 0x20261227ULL;
static unsigned rnd(void) {
  rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7;
  rng_state ^= rng_state << 17;
  return (unsigned)(rng_state >> 32);
}
static unsigned char *dup_exact(const unsigned char *p, size_t n) {
  unsigned char *q = (unsigned char *)malloc(n ? n : 1);
  if (n) memcpy(q, p, n);
  return q;
}
static ipin_identity ME, PEER;
static void mk_ids(void) {
  unsigned char seed[32];
  memset(seed, 0x11, 32); ipin_identity_from_seed(seed, &ME);
  memset(seed, 0x22, 32); ipin_identity_from_seed(seed, &PEER);
}
/* base32 id for an arbitrary pubkey (to name small-order points) */
static void id_from_pub(const unsigned char pub[32], char out[58]) {
  static const char B32[] = "abcdefghijklmnopqrstuvwxyz234567";
  int i, bits = 0, o = 0; unsigned val = 0;
  memcpy(out, "ipin1", 5); o = 5;
  for (i = 0; i < 32; i++) {
    val = (val << 8) | pub[i]; bits += 8;
    while (bits >= 5) { bits -= 5; out[o++] = B32[(val >> bits) & 31]; }
    val &= bits ? ((1u << bits) - 1) : 0;
  }
  if (bits > 0) out[o++] = B32[(val << (5 - bits)) & 31];
  out[o] = 0;
}

/* ---------------- frame layer ---------------- */
static void sec_frame(void) {
  unsigned char frame[512]; ipin_frame f; size_t flen, i;
  const char *msg = "name\naddr\ncaps";
  flen = ipin_pack(&ME, IPIN_MSG_REGISTER,
                   (const unsigned char *)msg, strlen(msg),
                   frame, sizeof frame);
  CHECK("pack ok", flen == IPIN_FRAME_HEAD + strlen(msg) + 64);
  CHECK("unpack ok", ipin_unpack(frame, flen, &f) == 1
        && f.type == 1 && !strcmp(f.sender, ME.id));
  /* every truncation, exact-size allocation */
  for (i = 0; i < flen; i++) {
    unsigned char *t = dup_exact(frame, i);
    CHECK("truncated frame refused", ipin_unpack(t, i, &f) == 0);
    free(t);
  }
  /* extensions: trailing garbage / NUL tail */
  { unsigned char t[600]; memcpy(t, frame, flen); t[flen] = 0;
    CHECK("trailing byte refused", ipin_unpack(t, flen + 1, &f) == 0);
    memset(t + flen, 0, 32);
    CHECK("trailing NULs refused", ipin_unpack(t, flen + 32, &f) == 0); }
  /* malformed payload_len values (header is signed, so these also
     fail the signature; the length check must fire first/safely) */
  { static const unsigned char lens[][4] = {
      {0,0,0,0},{0,0,0,1},{255,255,255,255},{128,0,0,0},
      {0,0,0,13},{0,0,0,15},{255,255,255,254} };
    size_t k;
    for (k = 0; k < sizeof lens / sizeof lens[0]; k++) {
      unsigned char t[512]; memcpy(t, frame, flen);
      memcpy(t + 6 + IPIN_ID_LEN, lens[k], 4);
      CHECK("bad payload_len refused", ipin_unpack(t, flen, &f) == 0);
    } }
  /* bad magic / ver / type 0 */
  { unsigned char t[512];
    memcpy(t, frame, flen); t[0] = 'X';
    CHECK("bad magic refused", ipin_unpack(t, flen, &f) == 0);
    memcpy(t, frame, flen); t[4] = 0;
    CHECK("ver 0 refused", ipin_unpack(t, flen, &f) == 0);
    memcpy(t, frame, flen); t[4] = 2;
    CHECK("ver 2 refused by v1 parser", ipin_unpack(t, flen, &f) == 0);
    memcpy(t, frame, flen); t[4] = 255;
    CHECK("ver 255 refused", ipin_unpack(t, flen, &f) == 0);
    memcpy(t, frame, flen); t[5] = 0;
    CHECK("type 0 refused", ipin_unpack(t, flen, &f) == 0); }
  /* sender id field attacks: embedded NUL, uppercase, non-base32,
     padding-bit alias, all-zero */
  { unsigned char t[512]; size_t k;
    for (k = 0; k < IPIN_ID_LEN; k += 7) {
      memcpy(t, frame, flen); t[6 + k] = 0;
      CHECK("NUL in sender refused", ipin_unpack(t, flen, &f) == 0);
    }
    memcpy(t, frame, flen); t[6] = 'I';
    CHECK("uppercase sender refused", ipin_unpack(t, flen, &f) == 0);
    memcpy(t, frame, flen); t[6 + 10] = '!';
    CHECK("non-base32 sender refused", ipin_unpack(t, flen, &f) == 0);
    memcpy(t, frame, flen); memset(t + 6, 0, IPIN_ID_LEN);
    CHECK("zero sender refused", ipin_unpack(t, flen, &f) == 0);
    /* last base32 char carries 4 padding bits: flip one */
    memcpy(t, frame, flen);
    { static const char B32[] = "abcdefghijklmnopqrstuvwxyz234567";
      const char *q = strchr(B32, t[6 + 56]);
      if (q) t[6 + 56] = (unsigned char)B32[((q - B32) ^ 1) & 31]; }
    CHECK("padding-bit alias sender refused",
          ipin_unpack(t, flen, &f) == 0); }
  /* every single-byte tamper of payload+sig, sampled header */
  for (i = 0; i < flen; i++) {
    unsigned char t[512]; memcpy(t, frame, flen); t[i] ^= 0x40;
    CHECK("single-byte tamper refused", ipin_unpack(t, flen, &f) == 0);
  }
  /* NULL / empty */
  CHECK("unpack NULL buf", ipin_unpack(NULL, flen, &f) == 0);
  CHECK("unpack NULL out", ipin_unpack(frame, flen, NULL) == 0);
  CHECK("unpack len 0", ipin_unpack(frame, 0, &f) == 0);
  /* payload with embedded NULs is binary at frame layer: a validly
     signed frame unpacks (malformed-payload policy is the shell's) */
  { unsigned char pl[5] = { 'a', 0, 'b', 0, 'c' }; unsigned char t[512];
    size_t n = ipin_pack(&ME, IPIN_MSG_REPORT, pl, 5, t, sizeof t);
    CHECK("NUL payload signed frame unpacks",
          n && ipin_unpack(t, n, &f) == 1 && f.plen == 5
          && !memcmp(f.payload, pl, 5)); }
  /* empty payload */
  { unsigned char t[512];
    size_t n = ipin_pack(&ME, IPIN_MSG_HEARTBEAT, NULL, 0, t, sizeof t);
    CHECK("empty payload roundtrip",
          n == IPIN_FRAME_HEAD + 64 && ipin_unpack(t, n, &f) == 1
          && f.plen == 0); }
}

/* ---------------- pack-side argument abuse ---------------- */
static void sec_pack(void) {
  unsigned char out[512]; const unsigned char *pl =
    (const unsigned char *)"x";
  CHECK("pack type 0", ipin_pack(&ME, 0, pl, 1, out, sizeof out) == 0);
  CHECK("pack type 256", ipin_pack(&ME, 256, pl, 1, out, sizeof out) == 0);
  CHECK("pack type -1", ipin_pack(&ME, -1, pl, 1, out, sizeof out) == 0);
  CHECK("pack unallocated type 34 refused (audit P2)",
        ipin_pack(&ME, 34, pl, 1, out, sizeof out) == 0);
  CHECK("pack unallocated type 200 refused (audit P2)",
        ipin_pack(&ME, 200, pl, 1, out, sizeof out) == 0);
  CHECK("pack payload over safety cap refused (audit P2)",
        ipin_pack(&ME, 1, pl, (size_t)IPIN_FRAME_PAYLOAD_MAX + 1,
                  out, sizeof out) == 0);
  CHECK("pack NULL me", ipin_pack(NULL, 1, pl, 1, out, sizeof out) == 0);
  { unsigned char zseed[32] = {0}; ipin_identity zid;
    memset(&zid, 0xAA, sizeof zid);
    CHECK("zero seed identity refused (audit P5)",
          ipin_identity_from_seed(zseed, &zid) == 0 && zid.id[0] == 0); }
  CHECK("pack NULL out", ipin_pack(&ME, 1, pl, 1, NULL, 512) == 0);
  CHECK("pack NULL payload plen>0",
        ipin_pack(&ME, 1, NULL, 1, out, sizeof out) == 0);
  CHECK("pack plen SIZE_MAX",
        ipin_pack(&ME, 1, pl, (size_t)-1, out, sizeof out) == 0);
  CHECK("pack plen 2^32",
        ipin_pack(&ME, 1, pl, (size_t)0x100000000ULL,
                  out, sizeof out) == 0);
  { size_t need = IPIN_FRAME_HEAD + 1 + 64;
    CHECK("pack outcap exact-1",
          ipin_pack(&ME, 1, pl, 1, out, need - 1) == 0);
    CHECK("pack outcap exact",
          ipin_pack(&ME, 1, pl, 1, out, need) == need); }
  /* unterminated id inside a heap-exact identity: strlen would
     read past the struct; must refuse cleanly */
  { ipin_identity *bad = (ipin_identity *)malloc(sizeof *bad);
    unsigned char sig[64];
    *bad = ME; memset(bad->id, 'a', sizeof bad->id);
    CHECK("pack unterminated id refused",
          ipin_pack(bad, 1, pl, 1, out, sizeof out) == 0);
    CHECK("sign unterminated id refused",
          ipin_sign(bad, pl, 1, sig) == 0);
    free(bad); }
  /* mismatched pub/priv/id */
  { ipin_identity bad = ME; unsigned char sig[64];
    bad.pub[0] ^= 1;
    CHECK("sign mismatched pub refused",
          ipin_sign(&bad, pl, 1, sig) == 0);
    bad = ME; bad.priv[0] ^= 8;
    CHECK("sign mismatched priv refused",
          ipin_sign(&bad, pl, 1, sig) == 0);
    strcpy(bad.id, PEER.id);
    CHECK("sign mismatched id refused",
          ipin_sign(&bad, pl, 1, sig) == 0); }
  /* verify_id argument abuse */
  { unsigned char sig[64]; char longid[128];
    ipin_sign(&ME, pl, 1, sig);
    CHECK("verify ok", ipin_verify_id(ME.id, pl, 1, sig) == 1);
    CHECK("verify NULL id", ipin_verify_id(NULL, pl, 1, sig) == 0);
    CHECK("verify NULL sig", ipin_verify_id(ME.id, pl, 1, NULL) == 0);
    CHECK("verify NULL msg len>0",
          ipin_verify_id(ME.id, NULL, 1, sig) == 0);
    memset(longid, 'a', sizeof longid - 1); longid[sizeof longid - 1] = 0;
    memcpy(longid, "ipin1", 5);
    CHECK("verify overlong id", ipin_verify_id(longid, pl, 1, sig) == 0);
    CHECK("pub_from_id short", ipin_pub_from_id("ipin1abc",
          (unsigned char[32]){0}) == 0);
    CHECK("pub_from_id NULL", ipin_pub_from_id(NULL,
          (unsigned char[32]){0}) == 0); }
}

/* ---------------- encrypted envelopes ---------------- */
static void enc_one(int ver) {
  unsigned char frame[1024], plain[1024]; ipin_frame f;
  unsigned char eph[32], nonce[24]; size_t flen, i;
  const char *msg = "secret hello";
  memset(eph, 0x33, 32); memset(nonce, 0x44, 24);
  if (ver == 6)
    flen = ipin_pack_encrypted(&ME, PEER.id, IPIN_MSG_REPORT,
             (const unsigned char *)msg, strlen(msg), eph, 12345,
             frame, sizeof frame);
  else
    flen = ipin_pack_encrypted2(&ME, PEER.id, IPIN_MSG_REPORT,
             (const unsigned char *)msg, strlen(msg), eph, nonce,
             frame, sizeof frame);
  CHECK("enc pack", flen > 0);
  if (!flen) return;
  { int ok = ver == 6
      ? ipin_unpack_encrypted(&PEER, frame, flen, plain, sizeof plain, &f)
      : ipin_unpack_encrypted2(&PEER, frame, flen, plain, sizeof plain, &f);
    CHECK("enc roundtrip", ok == 1 && f.type == IPIN_MSG_REPORT
          && f.plen == strlen(msg) && !memcmp(f.payload, msg, f.plen)
          && !strcmp(f.sender, ME.id)); }
  /* wrong recipient */
  { int ok = ver == 6
      ? ipin_unpack_encrypted(&ME, frame, flen, plain, sizeof plain, &f)
      : ipin_unpack_encrypted2(&ME, frame, flen, plain, sizeof plain, &f);
    CHECK("enc wrong recipient refused", ok == 0); }
  /* truncations (exact alloc) + tamper every byte */
  for (i = 0; i < flen; i += 3) {
    unsigned char *t = dup_exact(frame, i);
    int ok = ver == 6
      ? ipin_unpack_encrypted(&PEER, t, i, plain, sizeof plain, &f)
      : ipin_unpack_encrypted2(&PEER, t, i, plain, sizeof plain, &f);
    CHECK("enc truncated refused", ok == 0);
    free(t);
  }
  for (i = 0; i < flen; i++) {
    unsigned char t[1024]; int ok;
    memcpy(t, frame, flen); t[i] ^= 0x02;
    ok = ver == 6
      ? ipin_unpack_encrypted(&PEER, t, flen, plain, sizeof plain, &f)
      : ipin_unpack_encrypted2(&PEER, t, flen, plain, sizeof plain, &f);
    CHECK("enc tamper refused", ok == 0);
  }
  /* plain_cap too small by one */
  { int ok = ver == 6
      ? ipin_unpack_encrypted(&PEER, frame, flen, plain,
                              strlen(msg), &f) /* need 1+plen */
      : ipin_unpack_encrypted2(&PEER, frame, flen, plain,
                               strlen(msg), &f);
    CHECK("enc plain_cap-1 refused", ok == 0); }
  /* replay through guard: first ok, second refused, plaintext wiped */
  { ipin_enc_guard g; int ok1, ok2;
    ipin_enc_guard_init(&g);
    memset(plain, 0xAA, sizeof plain);
    ok1 = ipin_unpack_encrypted_g(&PEER, frame, flen, plain,
                                  sizeof plain, &f, &g);
    ok2 = ipin_unpack_encrypted_g(&PEER, frame, flen, plain,
                                  sizeof plain, &f, &g);
    CHECK("enc replay refused", ok1 == 1 && ok2 == 0);
    CHECK("enc replay wipes plaintext", plain[0] == 0 && plain[1] == 0);
    /* corrupted guard counters must not go out of bounds */
    g.next = (size_t)-1; g.count = (size_t)-1;
    CHECK("enc corrupt guard safe",
          ipin_unpack_encrypted_g(&PEER, frame, flen, plain,
                                  sizeof plain, &f, &g) == 0); }
}
static void sec_enc(void) {
  unsigned char frame[1024], plain[256]; ipin_frame f;
  unsigned char eph[32], nonce[24], zero[32] = {0};
  memset(eph, 0x33, 32); memset(nonce, 0x44, 24);
  enc_one(6); enc_one(25);
  /* pack-side abuse */
  CHECK("enc2 zero eph_seed",
        ipin_pack_encrypted2(&ME, PEER.id, 2,
          (const unsigned char *)"x", 1, zero, nonce,
          frame, sizeof frame) == 0);
  CHECK("enc2 zero nonce",
        ipin_pack_encrypted2(&ME, PEER.id, 2,
          (const unsigned char *)"x", 1, eph, zero,
          frame, sizeof frame) == 0);
  CHECK("enc inner type 0",
        ipin_pack_encrypted2(&ME, PEER.id, 0,
          (const unsigned char *)"x", 1, eph, nonce,
          frame, sizeof frame) == 0);
  CHECK("enc inner type 6 nested",
        ipin_pack_encrypted2(&ME, PEER.id, 6,
          (const unsigned char *)"x", 1, eph, nonce,
          frame, sizeof frame) == 0);
  CHECK("enc inner type 25 nested",
        ipin_pack_encrypted2(&ME, PEER.id, 25,
          (const unsigned char *)"x", 1, eph, nonce,
          frame, sizeof frame) == 0);
  CHECK("enc inner type 33 nested",
        ipin_pack_encrypted2(&ME, PEER.id, 33,
          (const unsigned char *)"x", 1, eph, nonce,
          frame, sizeof frame) == 0);
  CHECK("enc bad recipient id",
        ipin_pack_encrypted2(&ME, "ipin1bogus", 2,
          (const unsigned char *)"x", 1, eph, nonce,
          frame, sizeof frame) == 0);
  CHECK("enc plen huge",
        ipin_pack_encrypted2(&ME, PEER.id, 2,
          (const unsigned char *)"x", (size_t)-1, eph, nonce,
          frame, sizeof frame) == 0);
  /* small-order recipient pub (identity point): shared=0, refuse */
  { unsigned char ipub[32] = {1}; char iid[58];
    id_from_pub(ipub, iid);
    CHECK("enc2 to small-order pub refused",
          ipin_pack_encrypted2(&ME, iid, 2,
            (const unsigned char *)"x", 1, eph, nonce,
            frame, sizeof frame) == 0);
    CHECK("enc6 to small-order pub refused",
          ipin_pack_encrypted(&ME, iid, 2,
            (const unsigned char *)"x", 1, eph, 1,
            frame, sizeof frame) == 0); }
  /* forged envelope with small-order eph_pub, valid outer signature:
     attacker signs type-25 frame whose eph_pub is identity point */
  { unsigned char env[32 + 24 + 4 + 16]; size_t n;
    memset(env, 0, sizeof env); env[0] = 1; /* identity point */
    memset(env + 32, 0x44, 24);
    n = ipin_pack(&ME, IPIN_MSG_ENCRYPTED2, env, sizeof env,
                  frame, sizeof frame);
    CHECK("enc2 small-order eph refused",
          n && ipin_unpack_encrypted2(&PEER, frame, n, plain,
                                      sizeof plain, &f) == 0);
    n = ipin_pack(&ME, IPIN_MSG_ENCRYPTED, env, sizeof env,
                  frame, sizeof frame);
    CHECK("enc6 small-order eph refused",
          n && ipin_unpack_encrypted(&PEER, frame, n, plain,
                                     sizeof plain, &f) == 0); }
  /* cross-type confusion: type-6 frame into type-25 entry and vv. */
  { size_t n6 = ipin_pack_encrypted(&ME, PEER.id, 2,
                    (const unsigned char *)"x", 1, eph, 7,
                    frame, sizeof frame);
    CHECK("enc6 frame in enc2 entry refused",
          n6 && ipin_unpack_encrypted2(&PEER, frame, n6, plain,
                                       sizeof plain, &f) == 0); }
  /* FS session: unterminated owner ids */
  { ipin_fs_session s; unsigned char sseed[32];
    ipin_fs_peer_key *pk = (ipin_fs_peer_key *)malloc(sizeof *pk);
    memset(sseed, 0x55, 32);
    CHECK("fs init ok", ipin_fs_session_init(&PEER, 1, sseed,
          1000, 2000, &s) == 1);
    memset(pk, 0x61, sizeof *pk); /* owner_id unterminated, and
       every following field nonzero so strlen leaves the struct */
    memset(pk->pub, 0x62, 32);
    CHECK("enc3 unterminated peer owner refused",
          ipin_pack_encrypted3(&ME, pk, 2,
            (const unsigned char *)"x", 1, eph, nonce,
            frame, sizeof frame) == 0);
    free(pk);
    memset(s.owner_id, 'a', sizeof s.owner_id);
    s.not_before = ~0ULL; s.not_after = ~0ULL; /* no NUL after id */
    CHECK("fs pack unterminated owner refused",
          ipin_pack_session_key(&PEER, &s, frame, sizeof frame) == 0);
    CHECK("fs rotate unterminated owner refused",
          ipin_fs_session_rotate(&PEER, &s, 2, sseed, 1000, 2000) == 0);
    CHECK("enc3 unpack unterminated owner refused",
          ipin_unpack_encrypted3(&s, frame, 200, plain,
                                 sizeof plain, &f) == 0); }
}

/* ---------------- certificates / session guard ---------------- */
static void sec_cert(void) {
  ipin_cert c; unsigned char subj[32], nonce[8];
  size_t i;
  memset(subj, 0x66, 32); memset(nonce, 0x77, 8);
  CHECK("cert issue", ipin_cert_issue(&ME, IPIN_CERT_SESSION, subj,
        1000, 2000, nonce, &c) == 1);
  CHECK("cert verify", ipin_cert_verify(c.raw, IPIN_CERT_LEN, 1500,
        IPIN_CERT_SESSION, NULL) == 1);
  for (i = 0; i < IPIN_CERT_LEN; i++) {
    unsigned char *t = dup_exact(c.raw, i);
    CHECK("cert truncated refused",
          ipin_cert_verify(t, i, 1500, 0, NULL) == 0);
    free(t);
  }
  { unsigned char t[IPIN_CERT_LEN + 1];
    memcpy(t, c.raw, IPIN_CERT_LEN); t[IPIN_CERT_LEN] = 0;
    CHECK("cert extended refused",
          ipin_cert_verify(t, IPIN_CERT_LEN + 1, 1500, 0, NULL) == 0); }
  for (i = 0; i < IPIN_CERT_LEN; i++) {
    unsigned char t[IPIN_CERT_LEN];
    memcpy(t, c.raw, IPIN_CERT_LEN); t[i] ^= 0x10;
    CHECK("cert tamper refused",
          ipin_cert_verify(t, IPIN_CERT_LEN, 1500, 0, NULL) == 0);
  }
  CHECK("cert expired", ipin_cert_verify(c.raw, IPIN_CERT_LEN, 2000,
        0, NULL) == 0);
  CHECK("cert not yet", ipin_cert_verify(c.raw, IPIN_CERT_LEN, 999,
        0, NULL) == 0);
  CHECK("cert wrong purpose", ipin_cert_verify(c.raw, IPIN_CERT_LEN,
        1500, IPIN_CERT_TIME, NULL) == 0);
  CHECK("cert purpose garbage expected",
        ipin_cert_verify(c.raw, IPIN_CERT_LEN, 1500, 99, NULL) == 0);
  CHECK("cert issue bad purpose",
        ipin_cert_issue(&ME, 3, subj, 1000, 2000, nonce, &c) == 0);
  CHECK("cert issue empty window",
        ipin_cert_issue(&ME, 1, subj, 2000, 2000, nonce, &c) == 0);
  { ipin_cert big;
    CHECK("cert issue huge window refused (audit P4)",
          ipin_cert_issue(&ME, 1, subj, 1000, ~0ULL, nonce, &big) == 0);
    CHECK("cert issue nb=0 refused (audit P4)",
          ipin_cert_issue(&ME, 1, subj, 0, 2000, nonce, &big) == 0);
    CHECK("cert verify now=0 refused (audit P4)",
          ipin_cert_verify(c.raw, IPIN_CERT_LEN, 0, 0, NULL) == 0); }
  /* session consume + replay + corrupt guard */
  { ipin_session_guard g;
    ipin_session_guard_init(&g);
    CHECK("session consume once",
          ipin_session_consume_from(&g, c.raw, IPIN_CERT_LEN, 1500, ME.id) == 1);
    CHECK("session replay refused",
          ipin_session_consume_from(&g, c.raw, IPIN_CERT_LEN, 1500, ME.id) == 0);
    g.n = -5;
    CHECK("session corrupt guard refused",
          ipin_session_consume_from(&g, c.raw, IPIN_CERT_LEN, 1500, ME.id) == 0);
    g.n = IPIN_SESSION_GUARD_MAX + 1;
    CHECK("session overfull guard refused",
          ipin_session_consume_from(&g, c.raw, IPIN_CERT_LEN, 1500, ME.id) == 0); }
  /* guard state import abuse */
  { ipin_session_guard g; unsigned char blob[IPIN_SESSION_STATE_LEN];
    ipin_session_guard_init(&g);
    CHECK("session export",
          ipin_session_guard_export(&g, blob, sizeof blob)
            == IPIN_SESSION_STATE_LEN);
    CHECK("session import truncated",
          ipin_session_guard_import(&g, blob,
                                    IPIN_SESSION_STATE_LEN - 1) == 0);
    blob[0] ^= 1;
    CHECK("session import bad magic",
          ipin_session_guard_import(&g, blob, sizeof blob) == 0);
    blob[0] ^= 1; blob[21] = 0xFF; blob[22] = 0xFF;
    CHECK("session import n too big",
          ipin_session_guard_import(&g, blob, sizeof blob) == 0); }
}

/* ---------------- store ---------------- */
static ipin_store *new_store(void) {
  ipin_store *s = (ipin_store *)malloc(sizeof *s);
  ipin_store_init(s);
  return s;
}
static void sec_store(void) {
  ipin_store *s = new_store();
  char buf[8192]; size_t n;
  CHECK("register", ipin_store_register(s, "node-a", ME.id,
        "10.0.0.1", "store", 100) == 0);
  CHECK("append", ipin_store_append(s, ME.id, "title", "hello") == 0);
  CHECK("append dedup", ipin_store_append(s, ME.id, "title",
        "hello") == 0 && s->nentries == 1);
  CHECK("register non-canonical id refused (audit P3)",
        ipin_store_register(s, "x", "not-an-ipin-id", "", "", 1) == -1);
  CHECK("append non-canonical id refused (audit P3)",
        ipin_store_append(s, "nodeA", "t", "x") == -1);
  CHECK("name case shadow refused (audit P3)",
        ipin_store_register(s, "NODE-A", PEER.id, "", "", 1) == -1
        && ipin_store_find_name(s, "Node-A") != NULL
        && !strcmp(ipin_store_find_name(s, "Node-A")->id, ME.id));
  n = ipin_store_serialize(s, buf, sizeof buf);
  CHECK("serialize", n > 0);
  /* serialize into every too-small cap: 0, no partial success claim */
  { size_t cap;
    for (cap = 0; cap < n; cap++)
      CHECK("serialize small cap refused",
            ipin_store_serialize(s, buf, cap) == 0); }
  /* deserialize roundtrip + malformed corpus */
  { ipin_store *s2 = new_store();
    CHECK("deserialize roundtrip",
          ipin_store_deserialize(s2, buf, n) == 1
          && s2->nnodes == 1 && s2->nentries == 1);
    free(s2); }
  { static const char *bad[] = {
      "N\ta\tid\taddr\tcaps\t100",            /* no final newline */
      "N\ta\tid\taddr\tcaps\t100\n\n",        /* empty line */
      "X\ta\tb\n",                            /* unknown record */
      "N\ta\tid\n",                           /* missing fields */
      "E\tnode\ttitle\n",                     /* missing field */
      "E\tnode\tti\\xtle\ttext\n",            /* bad escape */
      "E\tnode\ttitle\ttext\\\n",             /* trailing backslash */
      "N\ta\tid\taddr\tcaps\t+5\n",           /* signed last_seen */
      "N\ta\tid\taddr\tcaps\t 5\n",           /* space last_seen */
      "N\ta\tid\taddr\tcaps\t99999999999999999999999\n", /* overflow */
      "N\ta\tid\taddr\tcaps\t5x\n",
      "N\ta\t\taddr\tcaps\t5\n",              /* empty id */
      "N\ta\tid\taddr\tcaps\t5\r\n",          /* CRLF */
      "\n", " \n", "\t\n",
    };
    size_t k;
    for (k = 0; k < sizeof bad / sizeof bad[0]; k++) {
      ipin_store *s2 = new_store();
      CHECK("deserialize malformed refused whole",
            ipin_store_deserialize(s2, bad[k], strlen(bad[k])) == 0
            && s2->nnodes == 0 && s2->nentries == 0);
      free(s2);
    }
    /* embedded NUL */
    { ipin_store *s2 = new_store();
      char t[64]; memcpy(t, "E\tnode\ttitle\tte", 16);
      t[16] = 0; memcpy(t + 17, "xt\n", 3);
      CHECK("deserialize embedded NUL refused",
            ipin_store_deserialize(s2, t, 20) == 0);
      free(s2); }
    /* duplicate node id / name conflict in one snapshot */
    { ipin_store *s2 = new_store(); char t[512];
      snprintf(t, sizeof t,
               "N\ta\t%s\taddr\tcaps\t5\nN\tb\t%s\taddr\tcaps\t6\n",
               ME.id, ME.id);
      CHECK("deserialize duplicate id refused",
            ipin_store_deserialize(s2, t, strlen(t)) == 0);
      snprintf(t, sizeof t,
               "N\ta\t%s\taddr\tcaps\t5\nN\ta\t%s\taddr\tcaps\t6\n",
               ME.id, PEER.id);
      CHECK("deserialize name conflict refused",
            ipin_store_deserialize(s2, t, strlen(t)) == 0);
      free(s2); }
    /* FREEZE 1.6 forward compat: extra tail fields are ignored,
       however many a future writer appends */
    { ipin_store *s2 = new_store(); char t[1024];
      snprintf(t, sizeof t,
               "N\ta\t%s\taddr\tcaps\t5\tst2:bat=9\tfuture1\tfuture2"
               "\tfuture3\tfuture4\n"
               "E\t%s\ttitle\ttext\textra1\textra2\textra3\n",
               ME.id, ME.id);
      CHECK("deserialize extra tail fields ignored",
            ipin_store_deserialize(s2, t, strlen(t)) == 1
            && s2->nnodes == 1 && s2->nentries == 1
            && !strcmp(s2->nodes[0].status, "st2:bat=9"));
      free(s2); }
    { ipin_store *s2 = new_store(); static char t[8192]; size_t o;
      o=(size_t)snprintf(t,sizeof t,"E\t%s\ttitle\ttext\t",ME.id);
      memset(t+o,'x',4000); t[o+4000]='\n'; t[o+4001]=0;
      CHECK("deserialize long future tail ignored",
            ipin_store_deserialize(s2,t,strlen(t))==1&&s2->nentries==1);
      CHECK("delete non-canonical id refused",
            ipin_store_delete(s2,"ipin1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","title",0)==-1);
      free(s2); }
    /* overlong field refused, not truncated */
    { ipin_store *s2 = new_store(); static char t[4096];
      strcpy(t, "E\tnode\t");
      memset(t + 7, 't', 200); strcpy(t + 207, "\ttext\n");
      CHECK("deserialize overlong title refused",
            ipin_store_deserialize(s2, t, strlen(t)) == 0);
      free(s2); } }
  /* corrupt in-memory store: counts and unterminated fields */
  { ipin_store *s2 = new_store();
    ipin_store_register(s2, "a", ME.id, "addr", "caps", 1);
    ipin_store_append(s2, ME.id, "title", "hello world");
    s2->nnodes = -1;
    CHECK("find_id corrupt count", ipin_store_find_id(s2, ME.id) == NULL);
    CHECK("serialize corrupt count",
          ipin_store_serialize(s2, buf, sizeof buf) == 0);
    s2->nnodes = IPIN_MAX_NODES + 5;
    CHECK("register corrupt count",
          ipin_store_register(s2, "b", PEER.id, "", "", 1) == -1);
    s2->nnodes = 1;
    memset(s2->nodes[0].name, 'a', IPIN_NAME_MAX); /* unterminated */
    CHECK("serialize unterminated field refused",
          ipin_store_serialize(s2, buf, sizeof buf) == 0);
    CHECK("find_name unterminated field safe",
          ipin_store_find_name(s2, "a") == NULL);
    CHECK("register name-conflict scan unterminated safe",
          ipin_store_register(s2, "a", PEER.id, "", "", 1) == -1);
    memset(s2->entries[0].title, 't', IPIN_TITLE_MAX);
    memset(s2->entries[0].text, 'x', IPIN_TEXT_MAX);
    { ipin_hit hits[4];
      CHECK("index search unterminated fields safe",
            ipin_index_search(s2, "hello", hits, 4) == 0); }
    CHECK("delete unterminated fields refused, no mutation",
          ipin_store_delete(s2, ME.id, "title", NULL) == -1
          && s2->nentries == 1);
    free(s2); }
  /* rate gate overflow-shaped inputs */
  { ipin_store_rate r;
    ipin_store_rate_init(&r, 10, 60);
    CHECK("rate allow", ipin_store_rate_allow(&r, 1000, 1) == 1);
    r.window_start = LONG_MIN; r.started = 1;
    CHECK("rate window_start LONG_MIN safe",
          ipin_store_rate_allow(&r, LONG_MAX, 1) == 1);
    ipin_store_rate_init(&r, 0, 60);
    CHECK("rate zero limit fails closed",
          ipin_store_rate_allow(&r, 1000, 1) == 0);
    ipin_store_rate_init(&r, 10, 60);
    CHECK("rate cost over limit",
          ipin_store_rate_allow(&r, 1000, 11) == 0);
    CHECK("rate negative cost",
          ipin_store_rate_allow(&r, 1000, -1) == 0);
    ipin_store_rate_init(&r, 10, 60); r.started = 99;
    CHECK("rate corrupt started refused (audit P8)",
          ipin_store_rate_allow(&r, 1000, 1) == 0); }
  free(s);
}

/* ---------------- cap policy / proof / replay ---------------- */
static void sec_cap(void) {
  /* owner_levels corpus, exact-size allocations */
  static const char *levels[] = {
    "status=3", "status=", "status=3,", ",,,", "status=33",
    "status=3abc", "status= 3", "=3", "status==3", "status=0",
    "status=4", "xstatus=3", "status=3,status=1", "", ",",
    "status", "status=3,,code.read=3"
  };
  size_t k;
  for (k = 0; k < sizeof levels / sizeof levels[0]; k++) {
    char *t = (char *)dup_exact((const unsigned char *)levels[k],
                                strlen(levels[k]) + 1);
    int lvl = ipin_cap_level("status", t);
    CHECK("cap level in range", lvl >= 2 && lvl <= 3);
    free(t);
  }
  CHECK("cap level raise", ipin_cap_level("status", "status=3") == 3);
  CHECK("cap level floor holds",
        ipin_cap_level("light.sim", "light.sim=1") == 3);
  CHECK("cap level NULL", ipin_cap_level("status", NULL) == 2);
  CHECK("cap floor NULL", ipin_cap_floor(NULL) == 0);
  CHECK("cap args NULL cap", ipin_cap_args_ok(NULL, "") == 0);
  CHECK("cap args traversal",
        ipin_cap_args_ok("code.read", "../etc/passwd") == 0);
  CHECK("cap args run non-py",
        ipin_cap_args_ok("code.run", "x.c") == 0);
  CHECK("cap args write control char",
        ipin_cap_args_ok("code.write", "x.py a\x01" "b") == 0);
  /* proof roundtrip + malformed corpus */
  { char proof[512]; char signer[64]; long exp = 0;
    CHECK("proof sign", ipin_cap_proof_sign(&ME, 1, "call-1234",
          "node-a", "light.sim", PEER.id, "on", 2000000000L,
          proof, sizeof proof) == 1);
    CHECK("proof verify", ipin_cap_proof_verify(proof, 1, "call-1234",
          "node-a", "light.sim", PEER.id, "on", 2000000000L - 60,
          signer, &exp) == 1 && !strcmp(signer, ME.id));
    CHECK("proof wrong args", ipin_cap_proof_verify(proof, 1,
          "call-1234", "node-a", "light.sim", PEER.id, "off",
          2000000000L - 60, signer, &exp) == 0);
    CHECK("proof expired", ipin_cap_proof_verify(proof, 1,
          "call-1234", "node-a", "light.sim", PEER.id, "on",
          2000000000L, signer, &exp) == 0);
    /* truncations / extensions / expiry-text malleability */
    { size_t plen = strlen(proof), i;
      for (i = 0; i < plen; i += 5) {
        char *t = (char *)dup_exact((const unsigned char *)proof, i + 1);
        t[i] = 0;
        CHECK("proof truncated refused",
              ipin_cap_proof_verify(t, 1, "call-1234", "node-a",
                "light.sim", PEER.id, "on", 2000000000L - 60,
                signer, &exp) == 0);
        free(t);
      }
      { char t[600]; strcpy(t, proof); strcat(t, "00");
        CHECK("proof extended refused",
              ipin_cap_proof_verify(t, 1, "call-1234", "node-a",
                "light.sim", PEER.id, "on", 2000000000L - 60,
                signer, &exp) == 0); }
      /* non-canonical expiry text must not verify: signer only
         ever emits plain decimal */
      { char t[600]; char *colon = strchr(proof + 7, ':');
        size_t head = (size_t)(colon - proof) + 1;
        memcpy(t, proof, head);
        sprintf(t + head, " %s", colon + 1); /* leading space */
        CHECK("proof space expiry refused",
              ipin_cap_proof_verify(t, 1, "call-1234", "node-a",
                "light.sim", PEER.id, "on", 2000000000L - 60,
                signer, &exp) == 0);
        memcpy(t, proof, head);
        sprintf(t + head, "+%s", colon + 1);
        CHECK("proof plus expiry refused",
              ipin_cap_proof_verify(t, 1, "call-1234", "node-a",
                "light.sim", PEER.id, "on", 2000000000L - 60,
                signer, &exp) == 0);
        memcpy(t, proof, head);
        sprintf(t + head, "0%s", colon + 1); /* leading zero */
        CHECK("proof leading-zero expiry refused",
              ipin_cap_proof_verify(t, 1, "call-1234", "node-a",
                "light.sim", PEER.id, "on", 2000000000L - 60,
                signer, &exp) == 0);
        memcpy(t, proof, head);
        sprintf(t + head, "99999999999999999999999:%s",
                strchr(colon + 1, ':') + 1);
        CHECK("proof overflow expiry refused",
              ipin_cap_proof_verify(t, 1, "call-1234", "node-a",
                "light.sim", PEER.id, "on", 2000000000L - 60,
                signer, &exp) == 0); } }
    /* unterminated signer id */
    { ipin_identity *bad = (ipin_identity *)malloc(sizeof *bad);
      *bad = ME; memset(bad->id, 'a', sizeof bad->id);
      CHECK("proof sign unterminated id refused",
            ipin_cap_proof_sign(bad, 1, "call-1234", "node-a",
              "light.sim", PEER.id, "on", 2000000000L,
              proof, sizeof proof) == 0);
      free(bad); } }
  /* replay guard: wrap, export/import keeps oldest-first eviction */
  { ipin_cap_replay r, r2; char id[32]; int i;
    unsigned char blob[IPIN_CAP_REPLAY_STATE_LEN];
    memset(&r, 0, sizeof r);
    for (i = 0; i < IPIN_CAP_REPLAY_MAX + 10; i++) {
      sprintf(id, "call-%04d", i);
      CHECK("replay fresh", ipin_cap_replay_check(&r, id) == 1);
    }
    sprintf(id, "call-%04d", IPIN_CAP_REPLAY_MAX + 9);
    CHECK("replay newest duplicate refused",
          ipin_cap_replay_check(&r, id) == 0);
    CHECK("replay export",
          ipin_cap_replay_export(&r, blob, sizeof blob)
            == IPIN_CAP_REPLAY_STATE_LEN);
    CHECK("replay import",
          ipin_cap_replay_import(&r2, blob, sizeof blob) == 1);
    /* after restart the newest id is still remembered, and the
       next fresh id evicts the OLDEST remembered, not the newest */
    sprintf(id, "call-%04d", IPIN_CAP_REPLAY_MAX + 9);
    CHECK("replay newest survives restart",
          ipin_cap_replay_check(&r2, id) == 0);
    { int j; char nid[32];
      for (j = 0; j < 10; j++) {
        sprintf(nid, "call-new%d", j);
        CHECK("replay fresh after restart",
              ipin_cap_replay_check(&r2, nid) == 1);
      } }
    sprintf(id, "call-%04d", IPIN_CAP_REPLAY_MAX + 9);
    CHECK("replay newest not evicted first after restart",
          ipin_cap_replay_check(&r2, id) == 0);
    CHECK("replay oldest evicted after restart",
          ipin_cap_replay_check(&r2, "call-0010") == 1);
    /* corrupt guard / ids */
    r.n = -1;
    CHECK("replay corrupt n", ipin_cap_replay_check(&r, "call-0001") == 0);
    memset(&r, 0, sizeof r); r.n = 1; r.next = 1;
    memset(r.ids[0], 'a', 65); /* unterminated */
    CHECK("replay unterminated stored id safe",
          ipin_cap_replay_check(&r, "call-0001") == 0);
    CHECK("replay short id", ipin_cap_replay_check(&r, "short") == 0);
    CHECK("replay bad chars",
          ipin_cap_replay_check(&r, "call 0001!") == 0);
    CHECK("replay import truncated",
          ipin_cap_replay_import(&r2, blob,
                                 IPIN_CAP_REPLAY_STATE_LEN - 1) == 0); }
  /* gate overflow-shaped inputs */
  { ipin_cap_gate g;
    ipin_cap_gate_init(&g, 5, 60, 0);
    CHECK("gate allow", ipin_cap_gate_check(&g, 1000) == 1);
    g.window_start = LONG_MIN; g.started = 1; g.count = 0;
    /* started with window_start<=0 is impossible via the API
       (now>0 enforced): corrupt state fails closed, and the
       subtraction never overflows */
    CHECK("gate window_start LONG_MIN fails closed",
          ipin_cap_gate_check(&g, LONG_MAX) == 0);
    ipin_cap_gate_init(&g, 5, 60, 0);
    CHECK("gate now 0 refused", ipin_cap_gate_check(&g, 0) == 0);
    CHECK("gate now negative refused",
          ipin_cap_gate_check(&g, -100) == 0);
    ipin_cap_gate_init(&g, 5, 60, 0); g.started = 99;
    CHECK("gate corrupt started refused (audit P8)",
          ipin_cap_gate_check(&g, 1000) == 0); }
}

/* ---------------- AEAD raw ---------------- */
static void sec_aead(void) {
  unsigned char key[32], nonce[24], pt[300], ct[300], back[300];
  unsigned char tag[16]; size_t i;
  for (i = 0; i < 32; i++) key[i] = (unsigned char)i;
  for (i = 0; i < 24; i++) nonce[i] = (unsigned char)(i + 1);
  for (i = 0; i < sizeof pt; i++) pt[i] = (unsigned char)rnd();
  CHECK("aead encrypt", ipin_aead_encrypt(key, nonce,
        (const unsigned char *)"aad", 3, pt, sizeof pt, ct, tag) == 1);
  CHECK("aead decrypt", ipin_aead_decrypt(key, nonce,
        (const unsigned char *)"aad", 3, ct, sizeof ct, tag,
        back) == 1 && !memcmp(back, pt, sizeof pt));
  for (i = 0; i < sizeof ct; i += 17) {
    unsigned char t[300]; memcpy(t, ct, sizeof t); t[i] ^= 1;
    memset(back, 0xAA, sizeof back);
    CHECK("aead ct tamper refused, pt untouched",
          ipin_aead_decrypt(key, nonce, (const unsigned char *)"aad",
            3, t, sizeof t, tag, back) == 0 && back[0] == 0xAA);
  }
  { unsigned char ttag[16]; memcpy(ttag, tag, 16); ttag[0] ^= 1;
    CHECK("aead tag tamper refused",
          ipin_aead_decrypt(key, nonce, (const unsigned char *)"aad",
            3, ct, sizeof ct, ttag, back) == 0); }
  CHECK("aead aad mismatch refused",
        ipin_aead_decrypt(key, nonce, (const unsigned char *)"aae",
          3, ct, sizeof ct, tag, back) == 0);
  CHECK("aead len 0", ipin_aead_encrypt(key, nonce, NULL, 0,
        NULL, 0, NULL, tag) == 1
        && ipin_aead_decrypt(key, nonce, NULL, 0, NULL, 0, tag,
                             NULL) == 1);
  CHECK("aead NULL key", ipin_aead_encrypt(NULL, nonce, NULL, 0,
        pt, 1, ct, tag) == 0);
  CHECK("aead aad NULL len>0", ipin_aead_encrypt(key, nonce, NULL, 3,
        pt, 1, ct, tag) == 0);
  /* in-place alias */
  memcpy(back, pt, sizeof pt);
  CHECK("aead in-place", ipin_aead_encrypt(key, nonce, NULL, 0,
        back, sizeof back, back, tag) == 1
        && ipin_aead_decrypt(key, nonce, NULL, 0, back, sizeof back,
                             tag, back) == 1
        && !memcmp(back, pt, sizeof pt));
}

/* ---------------- index ---------------- */
static void sec_index(void) {
  ipin_store *s = new_store(); ipin_hit hits[8];
  ipin_store_append(s, ME.id, "Hello World", "hello hello");
  ipin_store_append(s, ME.id, "other", "nothing");
  CHECK("index search", ipin_index_search(s, "hello", hits, 8) == 1
        && hits[0].entry == 0);
  CHECK("index empty query", ipin_index_search(s, "", hits, 8) == 0);
  CHECK("index NULL query", ipin_index_search(s, NULL, hits, 8) == 0);
  CHECK("index maxhits 0", ipin_index_search(s, "hello", hits, 0) == 0);
  CHECK("index maxhits -1", ipin_index_search(s, "hello", hits, -1) == 0);
  { static char q[600]; memset(q, 'a', sizeof q - 1);
    CHECK("index overlong query", ipin_index_search(s, q, hits, 8) == 0); }
  s->nentries = -3;
  CHECK("index corrupt nentries",
        ipin_index_search(s, "hello", hits, 8) == 0);
  s->nentries = IPIN_MAX_ENTRIES + 100;
  CHECK("index clamped nentries safe",
        ipin_index_search(s, "hello", hits, 8) >= 0);
  /* last entry unterminated: strlen would leave the allocation */
  { ipin_store *s3 = new_store();
    s3->nentries = IPIN_MAX_ENTRIES;
    memset(s3->entries[IPIN_MAX_ENTRIES - 1].title, 't',
           IPIN_TITLE_MAX);
    memset(s3->entries[IPIN_MAX_ENTRIES - 1].text, 'x',
           IPIN_TEXT_MAX);
    memset(s3->entries[IPIN_MAX_ENTRIES - 1].hash, 'x', 16);
    CHECK("index last-entry unterminated safe",
          ipin_index_search(s3, "hello", hits, 8) == 0);
    free(s3); }
  /* hit_insert with corrupt *n must not write out of bounds */
  { ipin_hit h[4]; int n = -1;
    ipin_hit_insert(h, &n, 4, 0, 10);
    CHECK("hit_insert negative n safe", n == -1);
    n = 100;
    ipin_hit_insert(h, &n, 4, 0, 10);
    CHECK("hit_insert oversized n safe", n <= 4); }
  free(s);
}

/* ---------------- compat semantics (FREEZE) ---------------- */
static void sec_compat(void) {
  unsigned char frame[1024]; ipin_frame f; size_t n;
  /* old plain types 1..5 still pack/unpack */
  { int t;
    for (t = 1; t <= 5; t++) {
      n = ipin_pack(&ME, t, (const unsigned char *)"old", 3,
                    frame, sizeof frame);
      CHECK("old type roundtrip", n && ipin_unpack(frame, n, &f) == 1
            && f.type == t);
    } }
  /* signed unknown future type: pack refuses to SEND it (P2),
     but a frame signed by a future peer still unpacks so the
     shell can ignore it without reply; signature enforced.
     Build it by hand: pack allocated, retag, re-sign. */
  n = ipin_pack(&ME, IPIN_MSG_MAX, (const unsigned char *)"future", 6,
                frame, sizeof frame);
  frame[5] = 200;
  ipin_sign(&ME, frame, IPIN_FRAME_HEAD + 6,
            frame + IPIN_FRAME_HEAD + 6);
  CHECK("unknown signed type unpacks for shell-ignore",
        n && ipin_unpack(frame, n, &f) == 1 && f.type == 200);
  frame[IPIN_FRAME_HEAD] ^= 1;
  CHECK("unknown type bad sig refused",
        ipin_unpack(frame, n, &f) == 0);
  /* every allocated type 1..33 packs/unpacks at frame layer */
  { int t;
    for (t = 1; t <= 33; t++) {
      n = ipin_pack(&ME, t, (const unsigned char *)"p", 1,
                    frame, sizeof frame);
      CHECK("allocated type frame roundtrip",
            n && ipin_unpack(frame, n, &f) == 1 && f.type == t);
    } }
  /* join/cap garbage-int sweep stays in deny/allow enum range */
  { int a, b, c;
    for (a = -2; a <= 5; a++) for (b = -2; b <= 5; b++)
      for (c = -2; c <= 5; c++) {
        int d = ipin_join_approve_decide(a, b, c, a, b, c);
        CHECK("join decide range", d >= 0 && d <= 6);
        d = ipin_cap_decide("status", NULL, a, b, c, a, b, "");
        CHECK("cap decide range", d >= 0 && d <= 10);
      } }
}

/* ---------------- mutation fuzz ---------------- */
static void sec_fuzz(void) {
  unsigned char frame[1024], plain[1024]; ipin_frame f;
  unsigned char eph[32], nonce[24]; size_t flen; int i;
  ipin_store *s = new_store();
  memset(eph, 0x33, 32); memset(nonce, 0x44, 24);
  flen = ipin_pack_encrypted2(&ME, PEER.id, IPIN_MSG_REPORT,
           (const unsigned char *)"fuzz target payload", 19,
           eph, nonce, frame, sizeof frame);
  CHECK("fuzz seed frame", flen > 0);
  for (i = 0; i < 6000; i++) {
    unsigned char t[1024]; size_t n = flen; int muts, m;
    memcpy(t, frame, flen);
    muts = 1 + rnd() % 4;
    for (m = 0; m < muts; m++) t[rnd() % flen] ^= (unsigned char)rnd();
    if (rnd() % 4 == 0) n = rnd() % (flen + 1); /* truncate */
    /* invariant: acceptance implies the frame re-verifies and
       lengths are self-consistent; plaintext never exceeds cap */
    if (ipin_unpack(t, n, &f)) {
      CHECK("fuzz accepted frame consistent",
            f.plen == n - IPIN_FRAME_HEAD - 64
            && ipin_unpack(t, n, &f) == 1);
    }
    if (ipin_unpack_encrypted2(&PEER, t, n, plain, sizeof plain, &f)) {
      CHECK("fuzz accepted envelope consistent",
            f.plen + 1 <= sizeof plain);
    }
    /* random store text */
    { char txt[256]; size_t k, len = rnd() % sizeof txt;
      static const char alpha[] = "NE\t\n\\abc0123\x01\x7f";
      for (k = 0; k < len; k++)
        txt[k] = alpha[rnd() % (sizeof alpha - 1)];
      if (ipin_store_deserialize(s, txt, len)) {
        char out[8192];
        CHECK("fuzz accepted store serializes",
              ipin_store_serialize(s, out, sizeof out) > 0
              || (s->nnodes == 0 && s->nentries == 0));
      } else {
        CHECK("fuzz refused store left empty",
              s->nnodes == 0 && s->nentries == 0);
      } }
    /* random proof-shaped strings */
    { char proof[300]; size_t k, len = 180 + rnd() % 80;
      char signer[64]; long exp;
      memcpy(proof, "proof1:", 7);
      for (k = 7; k < len; k++)
        proof[k] = "abc0123:xyz"[rnd() % 11];
      proof[len] = 0;
      CHECK("fuzz proof never verifies",
            ipin_cap_proof_verify(proof, 1, "call-1234", "node-a",
              "light.sim", PEER.id, "on", 2000000000L,
              signer, &exp) == 0);
    }
  }
  free(s);
}

int main(int argc, char **argv) {
  const char *only = argc > 1 ? argv[1] : "all";
  setvbuf(stdout, NULL, _IONBF, 0);
  mk_ids();
#define RUN(name, fn) do { \
    if (!strcmp(only, "all") || !strcmp(only, name)) { \
      int before = fails; fn(); \
      printf("section %-7s checks=%d fails=%d\n", name, checks, \
             fails - before); } } while (0)
  RUN("frame", sec_frame);
  RUN("pack", sec_pack);
  RUN("enc", sec_enc);
  RUN("cert", sec_cert);
  RUN("store", sec_store);
  RUN("cap", sec_cap);
  RUN("aead", sec_aead);
  RUN("index", sec_index);
  RUN("compat", sec_compat);
  RUN("fuzz", sec_fuzz);
  printf("test_malformed_fuzz: %d checks, %d fails\n", checks, fails);
  return fails ? 1 : 0;
}
