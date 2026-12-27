/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) */
#ifndef IPIN_BACKUP_H
#define IPIN_BACKUP_H
#include "../../core/ipin_core.h"
/* Seed backup text: shell-side (see ipin_backup.c). Format frozen
   in FREEZE.md 1.4; core keeps only cert/session decisions. */
/* ---- Seed backup / recovery (backup-file form) ----
   Text format (see FREEZE.md):
     IPIN-BACKUP-1
     name=<name>
     id=<ipin1...>
     seed=<64 hex>
     check=<8 hex: first 4 bytes of SHA512("IPIN-BACKUP-1"||seed)>
   Anyone holding this file holds the identity: store offline, never send. */
/* SAFETY/format cap, not configurable: a v1 backup file is a fixed
   few lines (name/id/seed/check); longer input is not a v1 backup. */
#define IPIN_BACKUP_MAX 512
/* Export backup text for seed+name. Returns length (no NUL counted) or 0. */
size_t ipin_backup_export(const unsigned char seed[32], const char *name,
                          char *out, size_t cap);
/* Import: validates header, checksum and that id matches seed.
   On success fills seed_out, name_out (cap>=64), identity_out (may be NULL). */
int ipin_backup_import(const char *text, size_t len,
                       unsigned char seed_out[32], char *name_out,
                       ipin_identity *identity_out);
#endif
