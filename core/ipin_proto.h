/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) */
#ifndef IPIN_PROTO_H
#define IPIN_PROTO_H
#include "ipin_core.h"
/* IPIN protocol v1 (frozen bottom layer).
   Frame: magic "IPIN" | ver(1) | type(1) | sender_id(57) | payload_len(4 BE) | payload | sig(64)
   Signature covers everything before sig. Receiver verifies by sender_id. */
#define IPIN_PROTO_VER 1
#define IPIN_ID_LEN 57
#define IPIN_FRAME_HEAD (4+1+1+IPIN_ID_LEN+4)
/* Highest allocated frame type. Senders (ipin_pack) may only
   emit allocated types 1..IPIN_MSG_MAX; receivers still unpack
   signed unknown types so old code ignores them per FREEZE
   forward compatibility. New types append above this. */
#define IPIN_MSG_MAX 33
/* SAFETY cap on ONE frame's payload, not a network scale
   limit: it bounds the memory/CPU a single peer frame can
   force a receiver to spend before signature verification.
   Network scale grows by more frames/nodes/shards, never by
   bigger frames; larger content is split across frames.
   Compile-time configurable for a closed deployment where
   EVERY receiver is raised together; the default matches the
   existing Python midlayer/gateway MAX_FRAME_BYTES (1 MiB). */
#ifndef IPIN_FRAME_PAYLOAD_MAX
#define IPIN_FRAME_PAYLOAD_MAX (1u<<20)
#endif
enum {
  IPIN_MSG_REGISTER = 1,  /* payload: name\naddr\ncaps[\nts\nnonce_hex]
                             tail fields added F1: ts+nonce freshness;
                             legacy 3-field form still parsed but must
                             not overwrite an existing online route */
  IPIN_MSG_REPORT   = 2,  /* payload: unified info text */
  IPIN_MSG_HEARTBEAT= 3,  /* payload: empty or addr */
  IPIN_MSG_QUERY    = 4,  /* payload: query word */
  IPIN_MSG_RESULT   = 5,  /* payload: result text */
  IPIN_MSG_ENCRYPTED= 6   /* DEPRECATED sending (use type 25 AEAD);
                             decrypt-compat only, frozen format kept
                             forever (FREEZE.md). Old receivers verify
                             sig then ignore unknown type 6. */
  ,IPIN_MSG_RELAY    = 7,  /* payload: target_name_or_id\ntext; HQ forwards raw signed frame */
  IPIN_MSG_PUNCH_REG= 8,  /* UDP to HQ: payload name; HQ records observed addr */
  IPIN_MSG_PUNCH_QUERY=9, /* UDP to HQ: payload peer name; HQ replies peer observed addr */
  IPIN_MSG_PUNCH_HELLO=10,/* UDP direct node->node hello (signed) */
  IPIN_MSG_SYNC     = 11, /* payload: serialized store snapshot, primary HQ -> backup HQ.
                             Receiver replaces its store ONLY for an authorized
                             sender (owner / configured primary HQ ids); empty or
                             truncated payload is refused, store kept */
  IPIN_MSG_DISCOVER = 12, /* UDP broadcast/multicast; HQ replies signed RESULT */
  IPIN_MSG_DELETE   = 13, /* payload: title[\ttext]; HQ deletes only entries
                             whose node_id == sender (own entries), replies
                             RESULT "ok deleted N total=M". Added 2026-12-26
                             per FREEZE.md (new types only appended; old
                             receivers verify sig then ignore unknown type,
                             so senders must require the RESULT reply). */
  IPIN_MSG_REPORT_EID=14  /* payload: "@eid <32hex>\n" title\ttext (one entry
                             per frame from the outbox flush). eid = hex of
                             SHA512(sender_id\0title\0text)[0..16), the same
                             key core store dedups by, so the id is stable
                             across offline queueing and resends. HQ replies
                             RESULT "ok reported eid=<eid> +N dedup=D
                             total=M" and never stores the same eid twice.
                             Added 2026-12-26 per FREEZE.md (appended type,
                             REPORT=2 semantics untouched; old HQ ignores
                             type 14 without ack, so senders probe with a
                             short timeout then fall back to REPORT). */
  ,IPIN_MSG_HEARTBEAT_STATUS=15 /* payload: "st2:bat=87,chg=1,wifi=1,bt=0"
                             dynamic device status (non-sensitive only:
                             battery %, charging, radio on/off; never
                             GPS coordinates, mic audio, camera frames).
                             Added 2026-12-26 per FREEZE.md: HEARTBEAT=3
                             payload semantics (empty or addr) untouched,
                             so status rides a new appended type. HQ
                             updates last_seen + node status, replies
                             RESULT "ok alive st2". Old HQ ignores type
                             15 without ack: senders probe once with a
                             short timeout, then fall back to type 3 for
                             the session. Static capability declaration
                             rides REGISTER caps as ";dev2:os=..,bat=1,
                             wifi=1,bt=1,gps=?,mic=1,cam=1,sens=acc+gyr"
                             (1=present 0=absent ?=unknown, presence
                             only). */
  ,IPIN_MSG_LABEL_REPORT=16 /* mid-layer: node -> mid, JSON label packet
                             {v,eid,node_name,owner,category,keywords,
                             min_level,content_hash,vector?}; NO title,
                             NO body (mid rejects packets carrying them);
                             node_id is the verified frame sender, never
                             payload-supplied. Added 2026-12-26 per
                             FREEZE.md (appended types only). */
  ,IPIN_MSG_LABEL_ACK   =17 /* mid -> node, JSON {ok,eid,added|changed|
                             unchanged|removed} or {ok:false,error} */
  ,IPIN_MSG_LABEL_QUERY =18 /* top -> mid, JSON {q,level?,owner?,limit?};
                             effective level is mapped server-side from
                             the verified sender id, payload level only
                             caps it (never raises it) */
  ,IPIN_MSG_LABEL_RESULT=19 /* mid -> top, JSON catalog hits, labels and
                             scores only, never title/body */
  ,IPIN_MSG_FETCH_REQUEST=20 /* top -> mid JSON {eid}; mid -> node same
                             type/payload after permission check */
  ,IPIN_MSG_FETCH_RESULT=21 /* node -> mid -> top, JSON {eid,title,text,
                             content_hash,stale} fetched live from the
                             node at fetch time; or {error,denied} */
  ,IPIN_MSG_LABEL_REMOVE=22 /* node -> mid, JSON {eid}; only the owning
                             node (verified sender) may remove its label */
  ,IPIN_MSG_ANNOUNCE=23 /* node mesh: area-wide announce after install.
                             payload: name\ncaps\nlinks\nport. Identity
                             and capability only, never data. Receivers
                             discover surrounding devices; presence is
                             permission level 1. Added 2026-12-26 per
                             FREEZE.md (appended types only). */
  ,IPIN_MSG_MESH_RELAY=24 /* node mesh hop relay. payload:
                             dst_id(57)|src_id(57)|ttl(1)|msg_id(8)|
                             inner ENCRYPTED frame bytes, forwarded
                             byte for byte by each hop (outer frame
                             re-signed by the forwarder). Relay nodes
                             see ciphertext only; destination rejects
                             tampering. Relay count/bytes are metered
                             for contribution credit. Permission at
                             the destination is the existing three
                             levels (1 presence, 2 read default,
                             3 modify). Added 2026-12-26. */
  ,IPIN_MSG_ENCRYPTED2=25 /* payload: encrypted envelope v2 (standard AEAD),
                             see below. Added 2026-12-26 security audit:
                             type 6 is a homebrew SHA512 construction with
                             no replay guard and no sender binding, so it
                             is deprecated for sending (receivers still
                             decrypt it for compatibility) and new senders
                             use type 25. Old receivers verify the outer
                             signature then ignore unknown type 25, exactly
                             like every appended type; senders that need an
                             acknowledgement must probe/fall back to type 6
                             only for a peer known to predate type 25.
                             Type 6 payload semantics are untouched. */
  ,IPIN_MSG_CAP_DECLARE=26 /* node -> HQ capability declaration.
                             payload lines: cap1 then
                             name:level:description per line
                             (level 2 read-only action, 3 execute;
                             description must not contain
                             ':'/LF/CR/tab, senders refuse).
                             HQ validates and records compact
                             ;act1:name=level,... in node caps.
                             Added 2026-12-26 appended only. */
  ,IPIN_MSG_CAP_CALL=27    /* caller -> HQ -> target node.
                             payload: call_id\ntarget\ncapability\n
                             owner_confirm(0|1)\nargs. HQ derives
                             caller level from verified sender
                             (default 2; level 3 only self or
                             HQ allowlist), never payload. Level 3
                             also requires owner_confirm=1. HQ
                             forwards raw signed frame only to an
                             online target; never queues execute. */
  ,IPIN_MSG_CAP_RESULT=28  /* target -> HQ -> caller.
                             payload: call_id\nok|error\nresult.
                             HQ routes only a pending call_id and
                             only from its target node. */
  ,IPIN_MSG_CAP_SWITCH=29  /* owner -> HQ -> target node.
                             payload: switch_id\ntarget\nkind\ncap\n
                             value\nowner_confirm(0|1); kind is
                             l3-on|l3-off|pool-on|pool-off|set-level.
                             Signed by the owner key (sender must be
                             the node itself or IPIN_CAP_OWNER_IDS on
                             the node); dangerous direction also
                             needs owner_confirm=1, set by the shell
                             only after platform owner verification
                             (unlock/biometric/seed/push approval).
                             Node replay-guards switch_id, records
                             every attempt, replies type 28.
                             Added 2026-12-26 appended only. */
  ,IPIN_MSG_JOIN_REQUEST=30 /* layered join request (ipin_join.h).
                             payload: join_id\nfrom\nto\nname, where
                             from/to are role names node|mid|high
                             (NODE=1 MID=2 HIGH=3; role is deployer
                             configuration, the same program runs as
                             mid or high) and name is the requester's
                             display name. The requester is the
                             verified frame sender, never a payload
                             field. Legal pairs only: node->mid,
                             node->high (direct, no mid label index,
                             must be marked as unindexed), mid->high,
                             mid->mid, high->high; all else refused.
                             Joining a mid or a high needs approval
                             (type 31); until approved the requester
                             is a stranger: level 1 presence only,
                             plus shared-pool level-2 read-only.
                             Added 2026-12-26 appended only. */
  ,IPIN_MSG_JOIN_DECISION=31 /* approval decision for a join.
                             payload: join_id\nsubject\nfrom\nto\n
                             decision\nconfirm, where subject is the
                             requester's ipin1 id, from/to are role
                             names as in type 30, decision is
                             approve|reject|revoke and confirm is
                             0|1. Signed by the approver (frame
                             sender): the receiver believes confirm
                             only from a signer authorized for the
                             target layer (owner/allowlist), and the
                             approver shell sets confirm=1 only after
                             platform owner confirmation (unlock /
                             biometric / seed / push approval).
                             Receivers replay-guard the decision key
                             join_id+subject+from+to+decision (not
                             join_id alone, or a later revoke of the
                             same join would be blocked): a replayed
                             decision frame is refused, so an old
                             approve cannot undo a revoke.
                             Core gate: ipin_join_approve_decide
                             (approve/revoke need authorized +
                             confirmed + fresh; reject needs
                             authorized + fresh). Approval grants
                             level-2 read only, never level 3.
                             Added 2026-12-26 appended only. */
  ,IPIN_MSG_SESSION_KEY=32 /* forward-secrecy session (prekey) announce.
                             payload: epoch u64 BE | session_pub(32) |
                             not_before u64 BE | not_after u64 BE.
                             Signed by the owner identity (frame sender
                             is the owner); the session keypair itself
                             is fresh random, NOT derived from the
                             identity seed. Receivers pin the expected
                             owner id, check the time window, and must
                             reject epoch <= highest epoch already seen
                             for that owner (rollback to a retired key
                             would defeat forward secrecy). Added
                             2026-12-26 appended only; old receivers
                             verify sig then ignore type 32. */
  ,IPIN_MSG_ENCRYPTED3=33  /* encrypted envelope v3, to a type-32
                             session key instead of the identity key.
                             payload: epoch u64 BE | eph_pub(32) |
                             nonce(24) | ciphertext | tag(16);
                             plaintext inner_type(1)|inner_payload.
                             XChaCha20-Poly1305 as type 25, key/AAD
                             additionally bind owner id + epoch +
                             session_pub (see below). Rotating the
                             session key and wiping the old private
                             key makes captured type-33 ciphertext
                             undecryptable even if the identity key
                             later leaks (forward secrecy for epochs
                             whose session private key is gone).
                             Type 6/25 semantics untouched; they have
                             NO forward secrecy and remain legacy.
                             Added 2026-12-26 appended only. */
};
/* pack signed frame into out; returns frame length, 0 on error */
size_t ipin_pack(const ipin_identity *me, int type,
                 const unsigned char *payload, size_t plen,
                 unsigned char *out, size_t outcap);
typedef struct {
  int type;
  char sender[IPIN_ID_LEN+1];
  const unsigned char *payload;
  size_t plen;
} ipin_frame;
/* unpack + verify signature; 1=ok 0=invalid/forged */
int ipin_unpack(const unsigned char *buf, size_t len, ipin_frame *out);
/* ---- Encrypted envelope (type 6 payload) ----
   eph_pub(32) | counter u64 BE | ciphertext | tag(16)
   Plaintext = inner_type(1) | inner_payload.
   Key agreement: ephemeral Ed25519 keypair (seed fed by shell, one per
   message) x recipient identity pubkey via vendored ed25519_key_exchange
   (Ed25519->Montgomery conversion, X25519-equivalent DH).
   Keys: SHA512(domain || shared || eph_pub || recipient_pub), separate
   ENC/MAC domains. Cipher: SHA512(key||counter||block) keystream XOR.
   Tag: first 16 bytes of SHA512(mac_key || eph_pub || counter || ct),
   encrypt-then-MAC, verified before decryption.
   NOTE: homebrew composition from vendored primitives, NOT an audited
   AEAD. Security audit 2026-12-26 (notes/security-audit-2026-12-26.md)
   confirmed: no replay protection, sender not bound in KDF/MAC
   (envelope can be re-wrapped under another identity), small-order
   points gave shared=0 (forgeable / decryptable by strangers), and
   counter was time(0) at every call site so an eph_seed repeat inside
   one second reuses the keystream. DEPRECATED for sending: use
   type 25 below. Decryption stays forever for old frames; the audit
   fixes that do not change the wire format (shared!=0, zero-seed and
   inner-type rejection, length-overflow caps, secret wiping) apply
   to both envelopes. */
#define IPIN_ENC_OVERHEAD (32+8+16)
/* Pack encrypted frame to recipient_id. DEPRECATED (type 6): prefer
   ipin_pack_encrypted2. Kept only to talk to pre-2026-12-26 peers.
   eph_seed: 32 fresh random bytes from shell, MUST NOT repeat and
   MUST NOT be all zero. counter: sender-chosen, unique per (eph key);
   do NOT pass time(0) (second granularity: a repeated eph_seed in
   the same second reuses the keystream). Returns frame length,
   0 on error. */
size_t ipin_pack_encrypted(const ipin_identity *me, const char *recipient_id,
                           int inner_type,
                           const unsigned char *payload, size_t plen,
                           const unsigned char eph_seed[32],
                           unsigned long long counter,
                           unsigned char *out, size_t outcap);
/* Verify outer signature + MAC, decrypt into plain_buf.
   out->type = inner_type, out->payload = plain_buf+1, out->plen set.
   1=ok, 0=invalid/forged/tampered/not-for-me.
   Type 6 only, NO replay protection (legacy entry point, signature
   frozen). New receivers use ipin_unpack_encrypted_g with a guard. */
int ipin_unpack_encrypted(const ipin_identity *me,
                          const unsigned char *buf, size_t len,
                          unsigned char *plain_buf, size_t plain_cap,
                          ipin_frame *out);
/* ---- Encrypted envelope v2 (type 25 payload, added 2026-12-26) ----
   eph_pub(32) | nonce(24) | ciphertext | tag(16)
   Plaintext = inner_type(1) | inner_payload (inner_type: allocated
   1..33 except envelope/session types 6/25/32/33; Q1).
   Key agreement: same ephemeral Ed25519 keypair x recipient identity
   pubkey as type 6, but a zero shared secret (small-order eph_pub or
   recipient pub) is rejected on both sides (contributory check).
   AEAD: XChaCha20-Poly1305 (RFC 8439 ChaCha20-Poly1305 with the
   HChaCha20 nonce extension), implemented in ipin_proto.c so every
   existing build list keeps working and --gc-sections drops it from
   nodes that never encrypt. Key = first 32 bytes of
   SHA512("IPIN-AEAD2-KEY" || shared || eph_pub || recipient_pub ||
   sender_pub); AAD = "IPIN-ENCRYPTED2" || sender_id(57) ||
   recipient_pub || eph_pub || nonce. Binding sender_pub/sender_id
   means a captured envelope re-wrapped under another identity fails
   authentication (type 6 did not bind the sender).
   nonce: 24 fresh random bytes from the shell (XChaCha's wide nonce
   makes random nonces safe); MUST NOT be all zero (caller-bug
   tripwire). eph_seed: 32 fresh random bytes, MUST NOT repeat or be
   all zero; if both repeat for the same sender/recipient the AEAD
   key+nonce repeat, which is catastrophic, so the shell random
   source must fail closed, never fall back to uninitialised bytes.
   Still no forward secrecy against later compromise of the
   recipient identity key (one-way offline envelope; captured
   ciphertext decrypts with that key). Plaintext length and
   sender/recipient metadata are visible to relays/HQ (no padding). */
#define IPIN_ENC2_OVERHEAD (32+24+16)
size_t ipin_pack_encrypted2(const ipin_identity *me, const char *recipient_id,
                            int inner_type,
                            const unsigned char *payload, size_t plen,
                            const unsigned char eph_seed[32],
                            const unsigned char nonce[24],
                            unsigned char *out, size_t outcap);
/* Type 25 only, no replay protection. Prefer the guarded variant. */
int ipin_unpack_encrypted2(const ipin_identity *me,
                           const unsigned char *buf, size_t len,
                           unsigned char *plain_buf, size_t plain_cap,
                           ipin_frame *out);
/* Replay guard for encrypted envelopes (types 6 and 25). Remembers
   SHA512("IPIN-ENC-GUARD" || sender_id || eph_pub || type)[0..16)
   of the last IPIN_ENC_GUARD_MAX successfully authenticated
   envelopes in per-sender buckets (16 buckets x 16; a flooding
   sender evicts only its own bucket). An immediate replay is
   rejected; a replay after the ring wraps, or after a restart
   (guard is in-memory only, not persisted), is NOT. Entries are
   recorded only after authentication succeeds, so forged frames
   cannot poison the guard, but anyone can encrypt valid envelopes
   to you and evict old entries: the guard bounds the replay window,
   it does not close it. Caller allocates; zero-initialise or call
   ipin_enc_guard_init. Not thread-safe: serialise access. */
/* SAFETY cap, deliberately not configurable: replay-guard ring
   (256x16B = 4 KiB). The persisted replay-state blob length and its
   u16 next/count fields (shell/common/ipin_replay_state.h) assume
   exactly this size, and mini-class devices budget this RAM.
   Raising it needs a new state format version, not a -D flag;
   scale by sharding peers across shards instead. */
#define IPIN_ENC_GUARD_MAX 256
typedef struct {
  unsigned char seen[IPIN_ENC_GUARD_MAX][16];
  size_t next;   /* ring write position */
  size_t count;  /* entries recorded, capped at IPIN_ENC_GUARD_MAX */
} ipin_enc_guard;
void ipin_enc_guard_init(ipin_enc_guard *g);
/* Decrypt type 6 or type 25 with replay rejection. guard may be
   NULL, which means NO replay protection (documented, for one-shot
   tools and peek-then-dispatch paths that consume the frame once
   through a guarded call). On replay the plaintext buffer is wiped
   and 0 returned. */
int ipin_unpack_encrypted_g(const ipin_identity *me,
                            const unsigned char *buf, size_t len,
                            unsigned char *plain_buf, size_t plain_cap,
                            ipin_frame *out, ipin_enc_guard *guard);
/* Raw XChaCha20-Poly1305 AEAD, exposed for test vectors and for
   other-language implementations to check interop against.
   ct may alias pt. decrypt verifies the tag (constant time) before
   writing any plaintext; on failure pt is untouched. 1=ok 0=fail. */
int ipin_aead_encrypt(const unsigned char key[32],
                      const unsigned char nonce[24],
                      const unsigned char *aad, size_t aad_len,
                      const unsigned char *pt, size_t len,
                      unsigned char *ct, unsigned char tag[16]);
int ipin_aead_decrypt(const unsigned char key[32],
                      const unsigned char nonce[24],
                      const unsigned char *aad, size_t aad_len,
                      const unsigned char *ct, size_t len,
                      const unsigned char tag[16],
                      unsigned char *pt);

/* ---- Forward-secrecy session keys (types 32/33, added 2026-12-26) ----
   Recipient generates a fresh random session keypair per epoch,
   announces session_pub in a type-32 frame signed by its identity,
   senders encrypt type 33 to session_pub (never to the identity
   pub), and rotation wipes the old session private key. After
   rotation+wipe, captured ciphertext of old epochs cannot be
   decrypted with the new session key nor with the identity key.
   Limits (honest): (a) no protection for the current epoch before
   rotation, nor if the session seed is derived from / stored with
   the identity seed -- the shell MUST feed fresh CSPRNG bytes and
   must not persist retired session private keys; (b) in-flight
   old-epoch frames fail after rotation (no grace key is kept, by
   design); (c) sender must remember the highest epoch seen per
   owner and pass it as last_epoch, or a replayed old type-32
   announce could roll it back to a retired (possibly leaked) key;
   (d) metadata/length visible as in type 25; (e) shell/HQ wiring,
   rotation cadence and highest-epoch persistence are implemented
   and deployed (FREEZE 1.9); production epoch rotation itself
   has not been separately measured -- PARTIAL. */
#define IPIN_FS_ANNOUNCE_LEN (8+32+8+8)
#define IPIN_ENC3_OVERHEAD (8+32+24+16)
typedef struct {
  unsigned long long epoch;      /* >=1, strictly increases per owner */
  unsigned char pub[32];
  unsigned char priv[64];        /* wipe on rotation, never persist retired */
  char owner_id[IPIN_ID_LEN+1];
  unsigned long long not_before; /* unix seconds, inclusive */
  unsigned long long not_after;  /* unix seconds, exclusive */
} ipin_fs_session;
typedef struct {
  char owner_id[IPIN_ID_LEN+1];
  unsigned long long epoch;
  unsigned char pub[32];
  unsigned long long not_before;
  unsigned long long not_after;
} ipin_fs_peer_key;
/* seed: 32 fresh CSPRNG bytes from shell, must not repeat, must not
   be all zero, must not be derived from the identity seed. Core
   guardrails (F1): the identity seed itself is refused (its
   keypair pub equals the owner pub), and the validity window must
   be sane: not_before>0 and length <= IPIN_FS_MAX_WINDOW_SEC, so
   a session key cannot be announced as valid forever. The _at
   forms additionally require now inside the window. */
/* SAFETY cap, not configurable: a session key may not be announced
   valid for over ~1 year, so a leaked/forgotten epoch cannot stay
   usable forever. Rotation cadence itself is shell-configured. */
#define IPIN_FS_MAX_WINDOW_SEC (366ULL*86400ULL)
int ipin_fs_session_init_at(const ipin_identity *owner,
                            unsigned long long epoch,
                            const unsigned char seed[32],
                            unsigned long long not_before,
                            unsigned long long not_after,
                            unsigned long long now,
                            ipin_fs_session *out);
int ipin_fs_session_init(const ipin_identity *owner,
                         unsigned long long epoch,
                         const unsigned char seed[32],
                         unsigned long long not_before,
                         unsigned long long not_after,
                         ipin_fs_session *out);
void ipin_fs_session_wipe(ipin_fs_session *s);
/* Rotate in place: new_epoch must exceed current epoch, and the
   new seed must differ from the current session seed (same pub =
   no rotation, refused with the old session left intact) and
   from the identity seed. Old private key is wiped BEFORE the
   new key is installed; on failure after validation the session
   is left wiped (fail closed), never half-rotated. */
int ipin_fs_session_rotate(const ipin_identity *owner,
                           ipin_fs_session *s,
                           unsigned long long new_epoch,
                           const unsigned char seed[32],
                           unsigned long long not_before,
                           unsigned long long not_after);
/* Pack type-32 announce signed by owner. Returns frame length. */
size_t ipin_pack_session_key(const ipin_identity *owner,
                             const ipin_fs_session *s,
                             unsigned char *out, size_t outcap);
/* Verify type-32 announce: outer signature, sender == expected
   owner, epoch > last_epoch (pass 0 if none seen), now in window.
   1=ok. Caller persists last_epoch per owner. */
int ipin_unpack_session_key(const unsigned char *buf, size_t len,
                            const char *expected_owner_id,
                            unsigned long long now,
                            unsigned long long last_epoch,
                            ipin_fs_peer_key *out);
/* Pack type 33 to a verified peer session key. eph_seed/nonce rules
   as type 25. An uninitialised/partial peer key (epoch 0, zero
   pub, non-canonical owner id, empty/oversized window) is refused;
   the _at form also refuses an expired/not-yet-valid window.
   Returns frame length, 0 on error. */
size_t ipin_pack_encrypted3_at(const ipin_identity *me,
                               const ipin_fs_peer_key *peer,
                               int inner_type,
                               const unsigned char *payload, size_t plen,
                               const unsigned char eph_seed[32],
                               const unsigned char nonce[24],
                               unsigned long long now,
                               unsigned char *out, size_t outcap);
size_t ipin_pack_encrypted3(const ipin_identity *me,
                            const ipin_fs_peer_key *peer,
                            int inner_type,
                            const unsigned char *payload, size_t plen,
                            const unsigned char eph_seed[32],
                            const unsigned char nonce[24],
                            unsigned char *out, size_t outcap);
/* Decrypt type 33 with the CURRENT session only: epoch in frame
   must equal session epoch, so old-epoch ciphertext is rejected
   after rotation even before AEAD is tried. 1=ok. */
/* Strict form: now must be inside the session window. */
int ipin_unpack_encrypted3_at(const ipin_fs_session *s,
                           unsigned long long now,
                           const unsigned char *buf, size_t len,
                           unsigned char *plain_buf, size_t plain_cap,
                           ipin_frame *out);
int ipin_unpack_encrypted3_g_at(const ipin_fs_session *s,
                             unsigned long long now,
                             const unsigned char *buf, size_t len,
                             unsigned char *plain_buf, size_t plain_cap,
                             ipin_frame *out, ipin_enc_guard *guard);
/* Legacy form without clock: shells must use _at. */
int ipin_unpack_encrypted3(const ipin_fs_session *s,
                           const unsigned char *buf, size_t len,
                           unsigned char *plain_buf, size_t plain_cap,
                           ipin_frame *out);
int ipin_unpack_encrypted3_g(const ipin_fs_session *s,
                             const unsigned char *buf, size_t len,
                             unsigned char *plain_buf, size_t plain_cap,
                             ipin_frame *out, ipin_enc_guard *guard);
#endif
