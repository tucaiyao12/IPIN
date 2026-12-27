/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) */
#ifndef IPIN_CLASSIFY_H
#define IPIN_CLASSIFY_H
#include "../../core/ipin_index.h" /* ipin_store, ipin_hit, ipin_ai_ranker */
/* IPIN local classification index (2026-12-26, PARTIAL).
   Shell-side product logic (moved out of core 2026-12-26 optimize:
   base keeps only identity/protocol/data-index-query/cap-grading;
   keyword tables are product data, not protocol).
   Every node classifies its own entries locally with transparent
   keyword rules (Chinese + English substrings, title weighted x3).
   No protocol/frame change: class is a local index only, never sent
   on the wire unless a shell chooses to report it as plain text.
   Strong nodes plug ipin_class_ranker into the reserved
   ipin_ai_ranker slot (ipin_index_search_ai) to boost same-class
   hits; a real AI ranker can replace it later without protocol
   change. Rule table is extensible: pass extra rules to
   ipin_classify_with_rules, or edit the built-in table in .c. */
enum {
  IPIN_CLASS_OTHER = 0,
  IPIN_CLASS_STUDY,
  IPIN_CLASS_HEALTH,
  IPIN_CLASS_MONEY,
  IPIN_CLASS_DEVICE,
  IPIN_CLASS_FILE,
  IPIN_CLASS_COUNT
};
typedef struct { int cls; const char *kw; int weight; } ipin_class_rule;
/* built-in table size (data count, not a scale limit): 50 keywords
   (10/class) in compact blob form in .c; extend at runtime via
   ipin_classify_with_rules extra rules, no rebuild needed. The
   per-entry index array follows IPIN_MAX_ENTRIES (one shard). */
#define IPIN_CLASS_NRULES 50
/* English class name ("study"/"health"/...); "other" if out of range.
   Product output is English-only, printed once by shells. */
const char *ipin_class_name(int cls);
/* classify title+text (either may be NULL). scores[IPIN_CLASS_COUNT]
   filled when non-NULL. Returns best class, OTHER when no keyword
   hits. Ties keep the earlier class in enum order. */
int ipin_classify_text(const char *title, const char *text,
                       int scores[IPIN_CLASS_COUNT]);
/* same, plus caller-supplied extra rules (weight<=0 counts as 1) */
int ipin_classify_with_rules(const char *title, const char *text,
                             const ipin_class_rule *extra, int nextra,
                             int scores[IPIN_CLASS_COUNT]);
/* per-node local index over a store: class per entry + counts.
   Rebuild after store changes; entries beyond nentries ignored. */
typedef struct {
  int counts[IPIN_CLASS_COUNT];
  unsigned char entry_class[IPIN_MAX_ENTRIES];
  int nentries; /* entries covered by last build */
} ipin_class_index;
void ipin_class_index_build(const ipin_store *s, ipin_class_index *ix);
/* hits in one class; query NULL/"" = all of that class (score 1),
   else keyword score (title x3) within the class only.
   Returns hit count (<= maxhits), sorted by score desc. */
int ipin_class_index_search(const ipin_store *s, const ipin_class_index *ix,
                            int cls, const char *query,
                            ipin_hit *hits, int maxhits);
/* Example strong-node ranker for ipin_index_search_ai.
   ctx: NULL, or ipin_class_ranker_ctx*. Preferred class = ctx->cls
   when >0, else inferred by classifying the query itself.
   Score = keyword score (title x3) + boost (default 5) when the
   entry's class matches; same-class entries with no keyword hit
   are included with the boost alone. OTHER query = plain keyword. */
typedef struct {
  int cls;    /* 0 = infer from query */
  int boost;  /* 0 = default 5 */
  const ipin_class_index *index; /* NULL = classify entries on fly */
} ipin_class_ranker_ctx;
int ipin_class_ranker(const ipin_store *s, const char *query,
                      ipin_hit *hits, int maxhits, void *ctx);
#endif
