/* POSIX example of the generic mini core (Linux/macOS/router/old phone).
   Usage: ipin-mini <name> <hq-host> <port> [heartbeats] [interval_ms]
   Seed file: $IPIN_MINI_SEED or ./ipin-mini-seed
   Capabilities served: status (level 2), light.sim (level 3,
   SIMULATED state variable, no real actuator on this example).
   Env: IPIN_MINI_OWNER_ID=<owner ipin1 id>   level-3 allowlist/proof
        IPIN_MINI_APPROVED_IDS=id1,id2        level-2 caller list
        IPIN_MINI_L3=light.sim                owner-enable L3 item */
#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE 1
#define _DEFAULT_SOURCE 1
#include "ipin_mini.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static int fd_ = -1;
static int light_on_ = 0; /* simulated actuator state */
static const char *seed_path(void) {
  const char *p = getenv("IPIN_MINI_SEED");
  return p ? p : "ipin-mini-seed";
}
static int load_seed(void *c, unsigned char s[32]) {
  FILE *f = fopen(seed_path(), "rb"); (void)c;
  if (!f) return 0;
  int ok = fread(s, 1, 32, f) == 32; fclose(f); return ok;
}
static int save_seed(void *c, const unsigned char s[32]) {
  FILE *f = fopen(seed_path(), "wb"); (void)c;
  if (!f) return 0;
  int ok = fwrite(s, 1, 32, f) == 32; fclose(f); return ok;
}
static void fill_random(void *c, unsigned char *b, size_t n) {
  FILE *f = fopen("/dev/urandom", "rb"); (void)c;
  if (!f || fread(b, 1, n, f) != n) { fprintf(stderr, "no randomness\n"); exit(1); }
  fclose(f);
}
static int connect_hq(void *c, const char *host, int port) {
  struct sockaddr_in a; (void)c;
  fd_ = socket(AF_INET, SOCK_STREAM, 0);
  memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons(port);
  if (inet_pton(AF_INET, host, &a.sin_addr) != 1) return 0;
  return connect(fd_, (struct sockaddr *)&a, sizeof a) == 0;
}
static int send_all(void *c, const unsigned char *b, size_t n) {
  (void)c; while (n) { ssize_t w = send(fd_, b, n, 0); if (w <= 0) return 0; b += w; n -= w; }
  return 1;
}
static int recv_all(void *c, unsigned char *b, size_t n) {
  (void)c; while (n) { ssize_t r = recv(fd_, b, n, 0); if (r <= 0) return 0; b += r; n -= r; }
  return 1;
}
static void close_hq(void *c) { (void)c; if (fd_ >= 0) close(fd_); fd_ = -1; }
static void sleep_ms(void *c, int ms) { (void)c; usleep(ms * 1000); }
static void mlog(void *c, const char *s) { (void)c; printf("mini: %s\n", s); fflush(stdout); }
static long now_unix(void *c) { (void)c; return (long)time(0); }
static int wait_readable(void *c, int timeout_ms) {
  fd_set rf; struct timeval tv; (void)c;
  if (fd_ < 0) return -1;
  FD_ZERO(&rf); FD_SET(fd_, &rf);
  tv.tv_sec = timeout_ms / 1000; tv.tv_usec = (timeout_ms % 1000) * 1000;
  int r = select(fd_ + 1, &rf, 0, 0, &tv);
  return r > 0 ? 1 : (r == 0 ? 0 : -1);
}
static int cap_exec(void *c, const char *cap, const char *args,
                    char *out, size_t outcap) {
  (void)c;
  if (!strcmp(cap, "status")) {
    snprintf(out, outcap, "mini status light.sim=%s (simulated)",
             light_on_ ? "on" : "off");
    return 1;
  }
  if (!strcmp(cap, "light.sim")) {
    if (!strcmp(args, "on")) light_on_ = 1;
    else if (!strcmp(args, "off")) light_on_ = 0;
    else if (!strcmp(args, "toggle")) light_on_ = !light_on_;
    else if (strcmp(args, "status")) {
      snprintf(out, outcap, "light.sim args: on|off|toggle|status");
      return 0;
    }
    snprintf(out, outcap, "light.sim=%s (simulated)",
             light_on_ ? "on" : "off");
    return 1;
  }
  snprintf(out, outcap, "unknown capability");
  return 0;
}
static int caller_approved(void *c, const char *caller_id) {
  const char *e = getenv("IPIN_MINI_APPROVED_IDS"); (void)c;
  if (!e || !e[0]) return 0; /* no local list: nobody is level-2
                                approved (fail closed, audit P11);
                                set IPIN_MINI_APPROVED_IDS */
  size_t n = strlen(caller_id);
  const char *p = e;
  while (*p) {
    const char *comma = strchr(p, ',');
    size_t len = comma ? (size_t)(comma - p) : strlen(p);
    if (len == n && !memcmp(p, caller_id, n)) return 1;
    if (!comma) break;
    p = comma + 1;
  }
  return 0;
}

int main(int argc, char **argv) {
  static ipin_mini m;
  ipin_mini_platform pf = {0, load_seed, save_seed, fill_random, connect_hq,
                           send_all, recv_all, close_hq, sleep_ms, mlog,
                           now_unix, wait_readable, cap_exec,
                           caller_approved};
  if (argc < 4) {
    printf("ipin-mini <name> <hq-host> <port> [heartbeats] [interval_ms]\n");
    return 1;
  }
  if (!ipin_mini_init(&m, &pf, argv[1])) return 1;
  printf("name: %s\nid: %s\n", m.name, m.me.id); fflush(stdout);
  ipin_mini_add_cap(&m, "status", 2, "mini device status");
  ipin_mini_add_cap(&m, "light.sim", 3, "simulated light on off toggle");
  const char *owner = getenv("IPIN_MINI_OWNER_ID");
  if (owner && !ipin_mini_set_owner(&m, owner)) { printf("bad IPIN_MINI_OWNER_ID\n"); return 1; }
  const char *l3 = getenv("IPIN_MINI_L3");
  if (l3) ipin_mini_set_l3_enabled(&m, l3, 1);
  int hb = argc > 4 ? atoi(argv[4]) : -1;
  int interval = argc > 5 ? atoi(argv[5]) : 30000;
  int r = ipin_mini_run(&m, argv[2], atoi(argv[3]),
      "device\tmini generic tiny node\nnote\tmini core identity protocol report capability knowledge\n",
      hb, interval);
  printf("heartbeats ok: %d\n", r);
  return r < 0 ? 1 : 0;
}
