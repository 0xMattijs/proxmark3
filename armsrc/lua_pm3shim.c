//-----------------------------------------------------------------------------
// Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// See LICENSE.txt for the text of the license.
//-----------------------------------------------------------------------------
// libc glue for the on-device Lua core: the few functions the core needs that
// the firmware's string.c and libm do not already provide.
//-----------------------------------------------------------------------------
#include <stddef.h>
#include <stdarg.h>
#include <stdint.h>
#include "dbprint.h"
#include "pm3_cmd.h"        // FLAG_LOG for DbpStringEx

// firmware/libm symbols used below, declared at file scope to avoid nested externs
uint32_t GetTickCount(void);
int strcmp(const char *, const char *);
float powf(float, float);

int abs(int x) { return x < 0 ? -x : x; }

// Lua's l_sprintf maps to snprintf_. The firmware's printf.c has only the
// unbounded vsprintf; Lua pre-sizes the destination for each formatted item,
// as the firmware's own sprintf callers do, so the count bound is not enforced.
int vsprintf(char *dest, const char *fmt, va_list ap);
int snprintf_(char *buffer, size_t count, const char *format, ...) {
    (void)count;
    va_list ap;
    va_start(ap, format);
    int n = vsprintf(buffer, format, ap);
    va_end(ap);
    return n;
}

// output hooks referenced by lua_pm3conf.h. DbpString/Dbprintf are now
// literal-only macros (the .logtext scheme); runtime text goes through
// DbpStringEx, as lfops.c/iclass.c do.
void pm3_lua_write(const char *s, size_t l) {
    DbpStringEx(FLAG_LOG, s, l);
}

void pm3_lua_writeerr(const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsprintf(buf, fmt, ap);
    va_end(ap);
    DbpStringEx(FLAG_LOG, buf, n > 0 ? (size_t)n : 0);
}

unsigned int pm3_lua_seed(void) {
    return (unsigned int)GetTickCount();
}

// no error handler installed should never happen; make it loud and halt
void abort(void) {
    DbpString("[!] Lua: abort() called");
    for (;;) {}
}

int strcoll(const char *a, const char *b) {
    return strcmp(a, b);
}

void *memchr(const void *s, int c, size_t n) {
    const unsigned char *p = (const unsigned char *)s;
    while (n--) {
        if (*p == (unsigned char)c) return (void *)p;
        p++;
    }
    return NULL;
}

char *strstr(const char *hay, const char *needle) {
    if (!*needle) return (char *)hay;
    for (; *hay; hay++) {
        const char *h = hay, *n = needle;
        while (*h && *n && *h == *n) { h++; n++; }
        if (!*n) return (char *)hay;
    }
    return NULL;
}

// minimal decimal float parser for Lua numeric literals (no hex-float, no inf/nan)
float strtof(const char *s, char **endptr) {
    const char *p = s;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    int neg = 0;
    if (*p == '+' || *p == '-') { neg = (*p == '-'); p++; }

    float val = 0.0f;
    int any = 0;
    while (*p >= '0' && *p <= '9') { val = val * 10.0f + (float)(*p - '0'); p++; any = 1; }
    if (*p == '.') {
        p++;
        float scale = 0.1f;
        while (*p >= '0' && *p <= '9') { val += (float)(*p - '0') * scale; scale *= 0.1f; p++; any = 1; }
    }
    if (any && (*p == 'e' || *p == 'E')) {
        p++;
        int eneg = 0;
        if (*p == '+' || *p == '-') { eneg = (*p == '-'); p++; }
        int exp = 0;
        while (*p >= '0' && *p <= '9') { exp = exp * 10 + (*p - '0'); p++; }
        val *= powf(10.0f, (float)(eneg ? -exp : exp));
    }
    if (endptr) *endptr = (char *)(any ? p : s);
    return neg ? -val : val;
}
const char _ctype_[257] = {
  0, /* EOF */
  32,  32,  32,  32,  32,  32,  32,  32,  32,  40,  40,  40,
  40,  40,  32,  32,  32,  32,  32,  32,  32,  32,  32,  32,
  32,  32,  32,  32,  32,  32,  32,  32,  136,  16,  16,  16,
  16,  16,  16,  16,  16,  16,  16,  16,  16,  16,  16,  16,
  68,  68,  68,  68,  68,  68,  68,  68,  68,  68,  16,  16,
  16,  16,  16,  16,  16,  65,  65,  65,  65,  65,  65,  1,
  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,
  1,  1,  1,  1,  1,  1,  1,  16,  16,  16,  16,  16,
  16,  66,  66,  66,  66,  66,  66,  2,  2,  2,  2,  2,
  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,
  2,  2,  2,  16,  16,  16,  16,  32,  0,  0,  0,  0,
  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
  0,  0,  0,  0,
};

// ---- stubs: the file loader and default allocator are never used at runtime
// (scripts are loaded from a SPIFFS buffer via luaL_loadbuffer, and the VM
// installs its own allocator), but the symbols are referenced by lauxlib.c.
void *_impure_ptr = 0;

static int g_lua_errno;
int *__errno(void) { return &g_lua_errno; }

typedef void LUAFILE;
LUAFILE *fopen(const char *path, const char *mode) { (void)path; (void)mode; return 0; }
LUAFILE *freopen(const char *path, const char *mode, LUAFILE *f) { (void)path; (void)mode; (void)f; return 0; }
size_t fread(void *p, size_t sz, size_t n, LUAFILE *f) { (void)p; (void)sz; (void)n; (void)f; return 0; }
int getc(LUAFILE *f) { (void)f; return -1; }
int feof(LUAFILE *f) { (void)f; return 1; }
int ferror(LUAFILE *f) { (void)f; return 1; }
int fclose(LUAFILE *f) { (void)f; return 0; }
char *strerror(int e) { (void)e; return "error"; }

// ltablib randomized-pivot seed; GetTickCount is monotonic enough here
long clock(void) { return (long)GetTickCount(); }
long time(long *t) { long v = (long)GetTickCount(); if (t) *t = v; return v; }
