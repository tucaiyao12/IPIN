/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) */
#ifndef IPIN_KEYS_H
#define IPIN_KEYS_H
#include "ipin_core.h"
/* IPIN three-layer keys (core, pure computation; shell feeds seeds + clock).
   Layer 1: fixed identity key (ipin_identity, never expires, id = its pubkey).
   Layer 2: time key  - short/medium lived subkey certified by layer 1.
   Layer 3: session key - one-time subkey certified by layer 1,
            single-use enforced by ipin_session_guard.
            (Cert chaining layer2->layer3 is NOT implemented; see FREEZE.md.)
   Certificate wire layout (fixed, see FREEZE.md):
     "IPIN-CERT-1" (11) | purpose(1) | issuer_id(57) | subject_pub(32)
     | not_before u64 BE | not_after u64 BE | nonce(8) | sig(64)
   sig = issuer Ed25519 signature over all preceding bytes.
   Times are unix seconds fed by the shell clock; core never reads OS time. */
#define IPIN_CERT_TIME    1   /* purpose: time key */
#define IPIN_CERT_SESSION 2   /* purpose: one-time session key */
#define IPIN_CERT_LEN (11+1+57+32+8+8+8+64)
/* SAFETY cap on one subkey certificate's lifetime, aligned
   with the FS session window (IPIN_FS_MAX_WINDOW_SEC): time/
   session keys are short/medium lived by design and are
   reissued, so a longer window only extends exposure of a
   leaked subkey. Not a scale limit: any number of certs may
   be issued over time. */
#define IPIN_CERT_MAX_WINDOW_SEC (366ULL*86400ULL)
typedef struct {
  int purpose;
  char issuer[58];                 /* ipin1... id of layer-1 identity */
  unsigned char subject_pub[32];
  unsigned long long not_before;   /* unix seconds, inclusive */
  unsigned long long not_after;    /* unix seconds, exclusive */
  unsigned char nonce[8];
  unsigned char raw[IPIN_CERT_LEN];
} ipin_cert;
/* Issue cert for subject_pub, signed by fixed identity. 1=ok */
int ipin_cert_issue(const ipin_identity *issuer, int purpose,
                    const unsigned char subject_pub[32],
                    unsigned long long not_before,
                    unsigned long long not_after,
                    const unsigned char nonce[8], ipin_cert *out);
/* Parse + verify signature, purpose and time window. now = unix seconds.
   expected_purpose 0 = any. 1=valid, 0=invalid/expired/forged. */
int ipin_cert_verify(const unsigned char *raw, size_t len,
                     unsigned long long now, int expected_purpose,
                     ipin_cert *out);
/* Verify a message signed by the cert subject key, cert must be valid now.
   expected_issuer pins the trusted layer-1 id; NULL accepts a cert
   from ANY issuer, so callers that care whose subkey this is (all of
   them) should use the _from form. */
int ipin_cert_verify_msg_from(const unsigned char *cert_raw, size_t cert_len,
                         unsigned long long now, int expected_purpose,
                         const char *expected_issuer,
                         const unsigned char *msg, size_t msg_len,
                         const unsigned char sig[64]);
/* Legacy unpinned form: always fails closed. Use _from. */
int ipin_cert_verify_msg(const unsigned char *cert_raw, size_t cert_len,
                         unsigned long long now, int expected_purpose,
                         const unsigned char *msg, size_t msg_len,
                         const unsigned char sig[64]);
/* One-time session guard: remembers used session cert nonces+subject.
   ipin_session_consume returns 1 first time, 0 on replay/invalid/expired.
   SAFETY cap, deliberately not configurable: at MAX the guard fails
   closed (never evicts), and the persisted state blob below
   (u16 n + seen[MAX][40]) assumes exactly this size. Raising it
   needs a new state format version; shard issuers instead. */
#define IPIN_SESSION_GUARD_MAX 256
typedef struct {
  unsigned char seen[IPIN_SESSION_GUARD_MAX][40]; /* hash(issuer|subject|nonce)[0..40) */
  int n;
} ipin_session_guard;
void ipin_session_guard_init(ipin_session_guard *g);
/* expected_issuer as above; replay key binds issuer+subject+nonce. */
int ipin_session_consume_from(ipin_session_guard *g,
                         const unsigned char *cert_raw, size_t cert_len,
                         unsigned long long now,
                         const char *expected_issuer);
/* Legacy unpinned form: always fails closed. Use _from. */
int ipin_session_consume(ipin_session_guard *g,
                         const unsigned char *cert_raw, size_t cert_len,
                         unsigned long long now);
/* Persistent session-guard state (core computes the blob, the shell
   owns the file): without it a restart forgets consumed one-time
   session certs and an old cert replays as fresh. Blob layout:
     "IPIN-REPLAY-SESSION-1" (21) | n u16 BE | seen[MAX][40]
   Only hashes are stored. Shell must save after every successful
   consume (before acting on it) and fail closed if the save or a
   later load of a present-but-corrupt blob fails. The guard is
   still bounded: at MAX entries consume fails closed, it does not
   evict, so persistence cannot reopen old entries. */
#define IPIN_SESSION_STATE_LEN (21 + 2 + IPIN_SESSION_GUARD_MAX * 40)
size_t ipin_session_guard_export(const ipin_session_guard *g,
                                 unsigned char *out, size_t cap);
/* 1=ok, 0=corrupt (guard zeroed; caller must fail closed). */
int ipin_session_guard_import(ipin_session_guard *g,
                              const unsigned char *buf, size_t len);
#endif
