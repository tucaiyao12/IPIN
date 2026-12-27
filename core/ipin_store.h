/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) */
#ifndef IPIN_STORE_H
#define IPIN_STORE_H
#include <stddef.h>
/* IPIN store core: pure computation. Shell does file IO, core serializes. */
/* Scale caps (2026-12-26): these bound ONE shard's in-RAM store,
   they are NOT a network-wide limit. IPIN scales by sharding --
   many mid/high shards (federation), each holding its own store;
   a node/entry lives on its home shard and queries route there.
   Raising them at compile time (-DIPIN_MAX_NODES=... etc.) only
   enlarges one shard: RAM grows ~680B/node + ~720B/entry and the
   linear register/search/dedup scans get slower, so prefer more
   shards over one huge shard. Every translation unit linked into
   one program MUST use the same values (ipin_store layout/ABI).
   The serialized line format is unchanged, so an old store file
   loads into a bigger build; a file written by a bigger build is
   refused whole (never truncated) by a smaller build. */
#ifndef IPIN_MAX_NODES
#define IPIN_MAX_NODES 256
#endif
#ifndef IPIN_MAX_ENTRIES
#define IPIN_MAX_ENTRIES 4096
#endif
#if IPIN_MAX_NODES < 1 || IPIN_MAX_ENTRIES < 1
#error "IPIN_MAX_NODES/IPIN_MAX_ENTRIES must be >= 1"
#endif
/* Field-length caps below are SAFETY limits, deliberately not
   configurable: they bound one record/frame field so a peer cannot
   force unbounded allocation or alias records by truncation, and
   peers/HQ/mini all parse the same maxima. Longer content is
   split into more entries/frames, not a bigger field. */
#define IPIN_NAME_MAX 64
#define IPIN_ADDR_MAX 64
#define IPIN_CAPS_MAX 320 /* holds dev2 capability declaration */
#define IPIN_STATUS_MAX 160 /* heartbeat status tail field (st2:...) */
#define IPIN_TITLE_MAX 128
#define IPIN_TEXT_MAX 512
typedef struct {
  char name[IPIN_NAME_MAX];
  char id[64];
  char addr[IPIN_ADDR_MAX];
  char caps[IPIN_CAPS_MAX];
  long last_seen; /* seconds, fed by shell clock */
  char status[IPIN_STATUS_MAX]; /* last HEARTBEAT_STATUS payload, "" if none.
                                   Serialized as tail field after last_seen
                                   (FREEZE 1.6: new fields only at line end,
                                   old parsers ignore it). */
} ipin_node_rec;
typedef struct {
  char node_id[64];
  char title[IPIN_TITLE_MAX];
  char text[IPIN_TEXT_MAX];
  unsigned char hash[16]; /* SHA512(node_id\0title\0text)[0..16), dedup key.
                             Internal only; not serialized (recomputed). */
} ipin_entry;
typedef struct {
  ipin_node_rec nodes[IPIN_MAX_NODES]; int nnodes;
  ipin_entry entries[IPIN_MAX_ENTRIES]; int nentries;
} ipin_store;
void ipin_store_init(ipin_store *s);
/* Strict lengths (audit F1): any field that does not fit its
   buffer is REFUSED (-1 / load failure), never silently
   truncated -- a truncated id/name/title aliases a different
   record. NULL name/addr/caps/title/text/status count as "". */
/* register or update node by id; returns node index or -1.
   id must be a canonical ipin1 id (FREEZE 1.1), entries too.
   -1 also when name (ASCII casefold) is already held by a
   different id (no name shadowing, "Tutu" vs "tutu" included);
   callers must check the return value. */
int ipin_store_register(ipin_store *s, const char *name, const char *id,
                        const char *addr, const char *caps, long now);
int ipin_store_heartbeat(ipin_store *s, const char *id, const char *addr, long now);
/* remove the node record for id (presence/name/caps), freeing its
   name for a successor identity (seed rotation: owner revokes the
   old identity, approves the new one, new one registers the same
   name). Entries authored by id are KEPT (they stay attributed to
   the old id; deleting data is ipin_store_delete's job, owner-only
   paths decide). Returns 1 removed, 0 no such node, -1 bad input.
   Authorization is the caller's job: shells call this only on an
   owner-signed revoke/reject or when the name holder is no longer
   approved -- never on a stranger's say-so. */
int ipin_store_remove_node(ipin_store *s, const char *id);
/* heartbeat with device status: update last_seen + status text.
   Unknown id returns -1 (node must REGISTER first, same as heartbeat). */
int ipin_store_set_status(ipin_store *s, const char *id,
                          const char *status, long now);
/* append info entry, deduplicated by (node_id,title,text) content hash:
   re-reporting identical content returns the EXISTING index and does
   not grow nentries. Returns entry index or -1 (full). */
int ipin_store_append(ipin_store *s, const char *node_id,
                      const char *title, const char *text);
/* delete entries of node_id matching title (and text when non-NULL);
   returns removed count. Ownership check is the caller's job: HQ passes
   the verified frame sender as node_id, so a node can only delete its
   own entries. */
int ipin_store_delete(ipin_store *s, const char *node_id,
                      const char *title, const char *text);
const ipin_node_rec *ipin_store_find_id(const ipin_store *s, const char *id);
const ipin_node_rec *ipin_store_find_name(const ipin_store *s, const char *name);
/* serialize to text buffer; returns bytes written (no NUL), 0 if too small */
size_t ipin_store_serialize(const ipin_store *s, char *out, size_t cap);
/* parse serialized text; returns 1 ok. Malformed input is refused
   whole, never partially dropped: unknown record type, missing
   fields, overlong field, bad escape, embedded NUL, empty line,
   or a final line without '\n' (truncated snapshot) all fail.
   On failure the store is left EMPTY, never half-loaded.
   Extra tail fields beyond the known ones are ignored, however
   many there are (FREEZE 1.6 forward compatibility).
   Not thread-safe. */
int ipin_store_deserialize(ipin_store *s, const char *buf, size_t len);
/* Store-mutation rate gate (core decision, shell owns one state per
   sender): fixed window, cost-weighted. Register/report already had
   shell limits; heartbeat/status/delete/cap-declare/sync mutate or
   rewrite the store too and were unlimited (Codex review 2026-12-26).
   Fail closed: bad state/cost, cost over the whole limit, or a clock
   going backwards inside a window are refused and count nothing.
   Illegal config (limit<=0 or window_sec<=0) also fails closed:
   init stores it as-is and allow() refuses everything; it never
   falls back to a permissive default limit/window. */
typedef struct { long window_start; long window_sec; int limit; int count; int started; }
  ipin_store_rate;
void ipin_store_rate_init(ipin_store_rate *r, int limit, long window_sec);
/* 1 = allowed (cost counted), 0 = refused (nothing counted) */
int ipin_store_rate_allow(ipin_store_rate *r, long now, int cost);
#endif
