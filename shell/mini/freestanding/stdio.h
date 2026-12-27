/* Bare-metal shim: core/ipin_cap.c proof formatting uses snprintf.
   Declaration only; the platform libc (newlib etc.) provides it. */
#ifndef IPIN_MINI_STDIO_H
#define IPIN_MINI_STDIO_H
#include <stddef.h>
#include <stdarg.h>
int snprintf(char *buf, size_t cap, const char *fmt, ...);
int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap);
#endif
