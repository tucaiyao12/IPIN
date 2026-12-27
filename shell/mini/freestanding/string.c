#include "string.h"
void *memcpy(void *dst, const void *src, size_t n) {
  unsigned char *d = dst; const unsigned char *s = src;
  while (n--) *d++ = *s++;
  return dst;
}
void *memset(void *dst, int c, size_t n) {
  unsigned char *d = dst;
  while (n--) *d++ = (unsigned char)c;
  return dst;
}
void *memmove(void *dst, const void *src, size_t n) {
  unsigned char *d = dst; const unsigned char *s = src;
  if (d < s) { while (n--) *d++ = *s++; }
  else { d += n; s += n; while (n--) *--d = *--s; }
  return dst;
}
int memcmp(const void *a, const void *b, size_t n) {
  const unsigned char *x = a, *y = b;
  while (n--) { if (*x != *y) return *x - *y; x++; y++; }
  return 0;
}
size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
int strncmp(const char *a, const char *b, size_t n) {
  while (n && *a && *a == *b) { a++; b++; n--; }
  return n ? (unsigned char)*a - (unsigned char)*b : 0;
}
int strcmp(const char *a, const char *b) {
  while (*a && *a == *b) { a++; b++; }
  return (unsigned char)*a - (unsigned char)*b;
}
char *strchr(const char *s, int c) {
  while (*s && *s != c) s++;
  return *s == c ? (char *)s : 0;
}
char *strcpy(char *dst, const char *src) {
  char *d = dst; while ((*d++ = *src++)) {} return dst;
}
void *memchr(const void *s, int c, size_t n) {
  const unsigned char *p = s;
  while (n--) { if (*p == (unsigned char)c) return (void *)p; p++; }
  return 0;
}
char *strstr(const char *hay, const char *needle) {
  size_t nl = strlen(needle);
  if (!nl) return (char *)hay;
  for (; *hay; hay++)
    if (!strncmp(hay, needle, nl)) return (char *)hay;
  return 0;
}
char *strrchr(const char *s, int c) {
  const char *last = 0;
  for (;; s++) { if (*s == c) last = s; if (!*s) break; }
  return (char *)last;
}
