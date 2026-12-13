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
// Force-included into the on-device Lua core build (no libc stdio/setjmp)
//-----------------------------------------------------------------------------
#ifndef LUA_PM3CONF_H__
#define LUA_PM3CONF_H__

#include <stddef.h>

// 32-bit integers and single-precision floats to fit the Cortex-M4F FPU
#define LUA_32BITS 1

// gcc builtins need no libc; Lua keeps the error status itself, so 1 is enough
typedef void *pm3_lua_jmpbuf[5];
#define luai_jmpbuf             pm3_lua_jmpbuf
#define LUAI_THROW(L,c)         __builtin_longjmp((c)->b, 1)
#define LUAI_TRY(L,c,a)         if (__builtin_setjmp((c)->b) == 0) { a }

// use the firmware's printf implementation (printf.c), not newlib stdio
int snprintf_(char *buffer, size_t count, const char *format, ...);
#define snprintf snprintf_

void pm3_lua_write(const char *s, size_t l);
void pm3_lua_writeerr(const char *fmt, const char *p);
unsigned int pm3_lua_seed(void);

#define lua_writestring(s,l)        pm3_lua_write((s), (l))
#define lua_writeline()             pm3_lua_write("\n", 1)
#define lua_writestringerror(s,p)   pm3_lua_writeerr((s), (p))
#define luai_makeseed(L)            pm3_lua_seed()
#define lua_getlocaledecpoint()     '.'

#endif
