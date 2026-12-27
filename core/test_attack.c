/* IPIN core attack regression (audit 2026-12-26).
   Malformed frames, oversized lengths, tampering, replay, forgery,
   identity aliasing, backup/store/index abuse. Every CHECK is a
   behaviour that was exploitable or crashing before the fix. */
#include "ipin_proto.h"
#include "ipin_keys.h"
#include "ipin_store.h"
#include "../shell/common/ipin_classify.h"
#include "../shell/common/ipin_backup.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static int fails = 0, total = 0;
#define CHECK(name, cond) do { total++; \
  if (!(cond)) { fails++; printf("FAIL %s\n", name); } } while (0)
static ipin_identity mk(int v) {
  unsigned char s[32]; ipin_identity id;
  memset(s, v, 32); ipin_identity_from_seed(s, &id); return id;
}
int main(void) {
  ipin_identity me = mk(7), other = mk(9), subj = mk(11);
  unsigned char pub[32], sig[64], buf[1024];
  ipin_frame f; size_t n;
  /* ---- identity: canonical ids only ---- */
  CHECK("canonical id ok", ipin_pub_from_id(me.id, pub) && !memcmp(pub, me.pub, 32));
  { char alias[80]; const char *B = "abcdefghijklmnopqrstuvwxyz234567";
    strcpy(alias, me.id);
    alias[56] = B[(int)(strchr(B, alias[56]) - B) ^ 1]; /* padding bit */
    ipin_sign(&me, (const unsigned char *)"x", 1, sig);
    CHECK("alias id rejected", !ipin_pub_from_id(alias, pub));
    CHECK("alias verify rejected", !ipin_verify_id(alias, (const unsigned char *)"x", 1, sig));
    sprintf(alias, "%saaaa", me.id);
    CHECK("overlong id rejected", !ipin_pub_from_id(alias, pub));
    strcpy(alias, me.id); alias[56] = 0;
    CHECK("short id rejected", !ipin_pub_from_id(alias, pub));
    strcpy(alias, me.id); alias[5] = 'A';
    CHECK("uppercase id rejected", !ipin_pub_from_id(alias, pub)); }
  CHECK("sign NULL msg rejected", !ipin_sign(&me, 0, 5, sig));
  CHECK("verify NULL msg rejected", !ipin_verify_id(me.id, 0, 5, sig));
  /* ---- frames: malformed / forged / oversized ---- */
  n = ipin_pack(&me, IPIN_MSG_REPORT, (const unsigned char *)"hi", 2, buf, sizeof buf);
  CHECK("pack ok", n == IPIN_FRAME_HEAD + 2 + 64 && ipin_unpack(buf, n, &f));
  { unsigned char b2[1024]; memcpy(b2, buf, n); b2[5] = 0;
    ipin_sign(&me, b2, IPIN_FRAME_HEAD + 2, b2 + IPIN_FRAME_HEAD + 2);
    CHECK("signed type0 rejected", !ipin_unpack(b2, n, &f)); }
  CHECK("truncated rejected", !ipin_unpack(buf, n - 1, &f));
  CHECK("extended rejected", !ipin_unpack(buf, n + 1, &f));
  CHECK("empty rejected", !ipin_unpack(buf, 0, &f));
  CHECK("null rejected", !ipin_unpack(0, n, &f) && !ipin_unpack(buf, n, 0));
  { unsigned char b2[1024]; memcpy(b2, buf, n);
    b2[6 + IPIN_ID_LEN] = 0xFF; b2[7 + IPIN_ID_LEN] = 0xFF;
    b2[8 + IPIN_ID_LEN] = 0xFF; b2[9 + IPIN_ID_LEN] = 0xFF;
    CHECK("forged plen 4GiB rejected", !ipin_unpack(b2, n, &f)); }
  { unsigned char b2[1024]; memcpy(b2, buf, n); b2[IPIN_FRAME_HEAD] ^= 1;
    CHECK("tampered payload rejected", !ipin_unpack(b2, n, &f));
    memcpy(b2, buf, n); memcpy(b2 + 6, other.id, IPIN_ID_LEN);
    CHECK("sender swap rejected", !ipin_unpack(b2, n, &f)); }
  CHECK("pack type0 rejected", !ipin_pack(&me, 0, (const unsigned char *)"x", 1, buf, sizeof buf));
  CHECK("pack huge plen rejected",
        !ipin_pack(&me, 2, (const unsigned char *)"x", (size_t)0x100000000ULL, buf, sizeof buf));
  { ipin_identity bad = me; strcpy(bad.id, "ipin1short");
    CHECK("pack bad id len rejected",
          !ipin_pack(&bad, 2, (const unsigned char *)"x", 1, buf, sizeof buf)); }
  { /* payload aliasing the output buffer (memmove) */
    unsigned char b2[1024]; memcpy(b2 + IPIN_FRAME_HEAD, "alias-ok", 8);
    n = ipin_pack(&me, 2, b2 + IPIN_FRAME_HEAD, 8, b2, sizeof b2);
    CHECK("aliased payload packs", n && ipin_unpack(b2, n, &f)
          && f.plen == 8 && !memcmp(f.payload, "alias-ok", 8)); }
  /* ---- encrypted envelope: replay + forgery (guard) ---- */
  { unsigned char eph[32], nonce[24], plain[256];
    ipin_enc_guard g; ipin_enc_guard_init(&g);
    memset(eph, 3, 32); memset(nonce, 4, 24);
    n = ipin_pack_encrypted2(&me, other.id, IPIN_MSG_REPORT,
                             (const unsigned char *)"secret", 6,
                             eph, nonce, buf, sizeof buf);
    CHECK("enc2 pack", n > 0);
    CHECK("enc2 open", ipin_unpack_encrypted_g(&other, buf, n, plain, sizeof plain, &f, &g)
          && f.plen == 6 && !memcmp(f.payload, "secret", 6));
    CHECK("enc2 replay rejected",
          !ipin_unpack_encrypted_g(&other, buf, n, plain, sizeof plain, &f, &g));
    CHECK("enc2 wrong recipient rejected",
          !ipin_unpack_encrypted2(&me, buf, n, plain, sizeof plain, &f));
    buf[IPIN_FRAME_HEAD + 60] ^= 1;
    CHECK("enc2 tamper rejected",
          !ipin_unpack_encrypted2(&other, buf, n, plain, sizeof plain, &f));
    g.next = 99999; g.count = 99999; /* corrupted guard must not OOB */
    buf[IPIN_FRAME_HEAD + 60] ^= 1;
    CHECK("corrupted guard clamped",
          ipin_unpack_encrypted_g(&other, buf, n, plain, sizeof plain, &f, &g) == 0); }
  /* ---- certs / session guard: issuer binding ---- */
  { ipin_cert ca, cb; unsigned char nonce[8] = {1,2,3,4,5,6,7,8};
    ipin_session_guard g; ipin_session_guard_init(&g);
    CHECK("cert issue", ipin_cert_issue(&me, IPIN_CERT_SESSION, subj.pub, 100, 200, nonce, &ca)
          && ipin_cert_issue(&other, IPIN_CERT_SESSION, subj.pub, 100, 200, nonce, &cb));
    CHECK("consume pinned issuer ok",
          ipin_session_consume_from(&g, ca.raw, IPIN_CERT_LEN, 150, me.id) == 1);
    CHECK("consume replay rejected",
          ipin_session_consume_from(&g, ca.raw, IPIN_CERT_LEN, 150, me.id) == 0);
    CHECK("consume wrong issuer rejected",
          ipin_session_consume_from(&g, cb.raw, IPIN_CERT_LEN, 150, me.id) == 0);
    CHECK("same subj+nonce other issuer is not replay",
          ipin_session_consume_from(&g, cb.raw, IPIN_CERT_LEN, 150, other.id) == 1);
    CHECK("expired cert rejected",
          ipin_session_consume_from(&g, ca.raw, IPIN_CERT_LEN, 200, me.id) == 0);
    { unsigned char raw[IPIN_CERT_LEN]; memcpy(raw, ca.raw, sizeof raw); raw[20] ^= 1;
      CHECK("forged cert rejected",
            !ipin_cert_verify(raw, sizeof raw, 150, IPIN_CERT_SESSION, 0)); }
    ipin_sign(&subj, (const unsigned char *)"m", 1, sig);
    CHECK("cert msg pinned ok",
          ipin_cert_verify_msg_from(ca.raw, IPIN_CERT_LEN, 150, IPIN_CERT_SESSION,
                                    me.id, (const unsigned char *)"m", 1, sig));
    CHECK("cert msg wrong issuer rejected",
          !ipin_cert_verify_msg_from(ca.raw, IPIN_CERT_LEN, 150, IPIN_CERT_SESSION,
                                     other.id, (const unsigned char *)"m", 1, sig)); }
  /* ---- backup: strict parse ---- */
  { unsigned char seed[32], so[32]; char out[512], evil[1200], name[64];
    memset(seed, 7, 32);
    n = ipin_backup_export(seed, "node", out, sizeof out);
    CHECK("backup roundtrip", n && ipin_backup_import(out, n, so, name, 0)
          && !memcmp(so, seed, 32) && !strcmp(name, "node"));
    sprintf(evil, "IPIN-BACKUP-1JUNK\n%s", strchr(out, '\n') + 1);
    CHECK("backup header junk rejected", !ipin_backup_import(evil, strlen(evil), so, name, 0));
    sprintf(evil, "%sseed=%064d\n", out, 0);
    CHECK("backup duplicate seed rejected", !ipin_backup_import(evil, strlen(evil), so, name, 0));
    memcpy(evil, out, n); evil[20] = 0;
    CHECK("backup embedded NUL rejected", !ipin_backup_import(evil, n, so, name, 0));
    { char longname[100]; memset(longname, 'a', 99); longname[99] = 0;
      CHECK("backup long name export rejected",
            !ipin_backup_export(seed, longname, out, sizeof out) && out[0] == 0); }
    { char nm[41]; memset(nm, 'b', 40); nm[40] = 0;
      CHECK("backup small cap no partial seed",
            !ipin_backup_export(seed, nm, out, 200) && out[0] == 0); } }
  /* ---- store abuse ---- */
  { static ipin_store s; static char big[300 * 80]; char line[128], ser[2048];
    size_t o = 0; int i;
    ipin_store_init(&s);
    CHECK("register null id rejected", ipin_store_register(&s, "n", 0, "a", "", 1) < 0);
    CHECK("register empty id rejected", ipin_store_register(&s, "n", "", "a", "", 1) < 0);
    CHECK("register owner", ipin_store_register(&s, "owner", me.id, "a", "", 1) == 0);
    CHECK("name shadow rejected", ipin_store_register(&s, "owner", other.id, "b", "", 2) < 0);
    CHECK("same id rename ok", ipin_store_register(&s, "owner2", me.id, "a", "", 3) == 0);
    /* seed-rotation cleanup: remove_node frees the name, keeps data */
    CHECK("append before remove", ipin_store_append(&s, me.id, "t", "x") == 0);
    CHECK("remove_node ok", ipin_store_remove_node(&s, me.id) == 1
          && s.nnodes == 0 && s.nentries == 1
          && !ipin_store_find_name(&s, "owner2"));
    CHECK("remove_node absent", ipin_store_remove_node(&s, me.id) == 0);
    CHECK("remove_node bad id", ipin_store_remove_node(&s, 0) < 0
          && ipin_store_remove_node(&s, "") < 0);
    CHECK("successor registers freed name",
          ipin_store_register(&s, "owner2", other.id, "b", "", 4) == 0);
    CHECK("append null node rejected", ipin_store_append(&s, 0, "t", "x") < 0);
    ipin_store_init(&s);
    { const char *evil = "Nevil\tmallory\tipin1x\taddr\tcaps\t1\n";
      CHECK("Nevil record refused whole", !ipin_store_deserialize(&s, evil, strlen(evil))
            && s.nnodes == 0); }
    { const char *evil = "N\tn\tid1\ta\n";
      CHECK("short N record refused",
            !ipin_store_deserialize(&s, evil, strlen(evil)) && s.nnodes==0); }
    { const char *evil = "E\tid1\ttitle\n";
      CHECK("short E record refused",
            !ipin_store_deserialize(&s, evil, strlen(evil)) && s.nentries==0); }
    { const char *evil = "N\tn\tid1\ta\tc\t1";
      CHECK("truncated snapshot (no final NL) refused",
            !ipin_store_deserialize(&s, evil, strlen(evil)) && s.nnodes==0); }
    { char evil[64]; const char *base="N\tn\tid1\ta\tc\t1\n";
      memcpy(evil,base,strlen(base)+1); evil[4]=0;
      CHECK("embedded NUL refused",
            !ipin_store_deserialize(&s, evil, strlen(base)) && s.nnodes==0); }
    { const char *evil = "N\tn\\x\tid1\ta\tc\t1\n";
      CHECK("bad escape refused",
            !ipin_store_deserialize(&s, evil, strlen(evil)) && s.nnodes==0); }
    { char big_name[80]; char line2[256];
      memset(big_name,'a',79); big_name[79]=0;
      sprintf(line2,"N\t%s\tid1\ta\tc\t1\n",big_name);
      CHECK("overlong name field refused not truncated",
            !ipin_store_deserialize(&s, line2, strlen(line2)) && s.nnodes==0);
      CHECK("register overlong refused",
            ipin_store_register(&s,big_name,me.id,"a","",1)<0);
      CHECK("append overlong title refused",
            ipin_store_append(&s,me.id,big_name,"x")>=0
            && ipin_store_append(&s,me.id,
                 "0123456789012345678901234567890123456789"
                 "0123456789012345678901234567890123456789"
                 "0123456789012345678901234567890123456789"
                 "0123456789","x")<0);
    }
    { const char *dup = "N\ta\tid1\tx\tc\t1\nN\tb\tid1\ty\tc\t2\n";
      CHECK("duplicate node id in snapshot refused",
            !ipin_store_deserialize(&s, dup, strlen(dup)) && s.nnodes==0); }
    ipin_store_init(&s);
    { const char *evil = "N\tn\tid1\ta\tc\t99999999999999999999999\n";
      CHECK("last_seen overflow rejected, store empty",
            !ipin_store_deserialize(&s, evil, strlen(evil)) && s.nnodes == 0); }
    for (i = 0; i < 300; i++) {
      int m = sprintf(line, "N\tn%d\tid%d\ta\tc\t1\n", i, i);
      memcpy(big + o, line, m); o += m;
    }
    CHECK("300 nodes load fails, store empty",
          !ipin_store_deserialize(&s, big, o) && s.nnodes == 0);
    ipin_store_init(&s);
    ipin_store_register(&s, "n", me.id, "a", "", -5);
    n = ipin_store_serialize(&s, ser, sizeof ser);
    { static ipin_store s2;
      CHECK("negative last_seen roundtrip", n
            && ipin_store_deserialize(&s2, ser, n) && s2.nodes[0].last_seen == -5); }
    s.nnodes = 99999;
    CHECK("corrupted nnodes rejected", ipin_store_register(&s, "x", me.id, "a", "", 1) < 0
          && !ipin_store_find_id(&s, me.id)); }
  /* ---- index / classify abuse ---- */
  { static ipin_store s; ipin_hit hits[4]; ipin_class_index ix;
    ipin_class_rule r = {IPIN_CLASS_STUDY, "study", 2000000000};
    int sc[IPIN_CLASS_COUNT]; char q[600];
    ipin_store_init(&s);
    ipin_store_append(&s, me.id, "study plan", "study english");
    memset(q, 'a', sizeof q - 1); q[sizeof q - 1] = 0;
    CHECK("oversized query returns 0", ipin_index_search(&s, q, hits, 4) == 0);
    CHECK("normal query still hits", ipin_index_search(&s, "study", hits, 4) == 1);
    ipin_classify_with_rules("study study study", "", &r, 1, sc);
    CHECK("weight capped, no overflow", sc[IPIN_CLASS_STUDY] > 0 && sc[IPIN_CLASS_STUDY] <= 1000);
    s.nentries = IPIN_MAX_ENTRIES + 100; /* corrupted count: no OOB */
    ipin_class_index_build(&s, &ix);
    CHECK("class index clamped", ix.nentries == IPIN_MAX_ENTRIES);
    s.nentries = 1;
    CHECK("search null query", ipin_index_search(&s, 0, hits, 4) == 0); }
  /* ---- store mutation rate gate ---- */
  { ipin_store_rate r; ipin_store_rate_init(&r, 3, 60);
    CHECK("store rate allows to limit",
          ipin_store_rate_allow(&r, 1000, 2)
          && ipin_store_rate_allow(&r, 1001, 1));
    CHECK("store rate refuses over limit, counts nothing",
          !ipin_store_rate_allow(&r, 1002, 1) && r.count == 3);
    CHECK("store rate cost over limit refused",
          !ipin_store_rate_allow(&r, 2000, 4));
    CHECK("store rate bad cost refused",
          !ipin_store_rate_allow(&r, 2000, 0)
          && !ipin_store_rate_allow(&r, 2000, -1)
          && !ipin_store_rate_allow(0, 2000, 1));
    CHECK("store rate window resets",
          ipin_store_rate_allow(&r, 1060, 3));
    CHECK("store rate clock back refused",
          !ipin_store_rate_allow(&r, 1059, 1)); }
  { ipin_store_rate r;
    /* illegal config fails closed, never the 600/60 defaults */
    ipin_store_rate_init(&r, 0, 60);
    CHECK("store rate limit=0 refuses all (no default fallback)",
          !ipin_store_rate_allow(&r, 1000, 1) && r.limit == 0);
    ipin_store_rate_init(&r, -5, 60);
    CHECK("store rate limit<0 refuses all",
          !ipin_store_rate_allow(&r, 1000, 1));
    ipin_store_rate_init(&r, 600, 0);
    CHECK("store rate window=0 refuses all (no default fallback)",
          !ipin_store_rate_allow(&r, 1000, 1) && r.window_sec == 0);
    ipin_store_rate_init(&r, 600, -60);
    CHECK("store rate window<0 refuses all",
          !ipin_store_rate_allow(&r, 1000, 1)); }

  { /* R2 Q2/Q4: name hygiene + rate clock */
    ipin_store s; ipin_store_rate r;
    ipin_store_init(&s);
    CHECK("R2Q2 register tutu", ipin_store_register(&s,"tutu",me.id,"a","",1)==0);
    CHECK("R2Q2 trailing-space shadow rejected",
          ipin_store_register(&s,"tutu ",other.id,"b","",2)<0);
    CHECK("R2Q2 leading-space rejected",
          ipin_store_register(&s," tutu",other.id,"b","",2)<0);
    CHECK("R2Q2 empty name rejected",
          ipin_store_register(&s,"",other.id,"b","",2)<0);
    CHECK("R2Q2 control-char name rejected",
          ipin_store_register(&s,"a\tb\nc",other.id,"b","",2)<0);
    ipin_store_rate_init(&r,10,60);
    CHECK("R2Q4 rate now<0 refused, no window built",
          !ipin_store_rate_allow(&r,-100,1)&&!r.started);
    CHECK("R2Q4 rate now=0 refused",
          !ipin_store_rate_allow(&r,0,1)&&!r.started);
    CHECK("R2Q4 rate positive now still works",
          ipin_store_rate_allow(&r,1000,1)); }
  printf("test_attack: %d/%d ok\n", total - fails, total);
  return fails ? 1 : 0;
}
