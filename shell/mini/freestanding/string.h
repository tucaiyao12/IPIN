/* Minimal string.h for bare-metal targets with no libc (verify builds and
   tiny MCUs). On ESP-IDF/newlib, do NOT use this: system string.h wins. */
#ifndef IPIN_MINI_STRING_H
#define IPIN_MINI_STRING_H
#include <stddef.h>
void *memcpy(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
void *memmove(void *dst, const void *src, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
int strncmp(const char *a, const char *b, size_t n);
int strcmp(const char *a, const char *b);
char *strchr(const char *s, int c);
char *strcpy(char *dst, const char *src);
void *memchr(const void *s, int c, size_t n);
char *strstr(const char *hay, const char *needle);
char *strrchr(const char *s, int c);
#endif
