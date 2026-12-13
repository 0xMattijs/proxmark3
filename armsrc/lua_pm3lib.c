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
// On-device Lua heap and trimmed library set.
//
// The heap is a fixed static arena with a first-fit, boundary-tag allocator
// that coalesces neighbours on free. Lua's single alloc/realloc/free callback
// (lua_Alloc) is implemented on top of it. Only base, coroutine, table and
// string libraries are opened; os, io, math, utf8, debug and package are left
// out to keep the footprint small and avoid filesystem/time dependencies.
//-----------------------------------------------------------------------------
#include <stddef.h>
#include <stdint.h>
#include "lua.h"
#include "lualib.h"
#include "lauxlib.h"

#ifndef PM3_LUA_HEAP_SIZE
// measured heap peak for the sample samyrun script was ~11 KB; 24 KB leaves
// headroom for larger scripts while staying small on the device
#define PM3_LUA_HEAP_SIZE  (24 * 1024)
#endif

#define ALIGN8(n)   (((n) + 7u) & ~7u)
#define HDR         ALIGN8(sizeof(block_t))

typedef struct block_t {
    size_t         size;     // payload size, 8-aligned
    uint8_t        used;
    struct block_t *prev;    // physical neighbours (boundary tags via links)
    struct block_t *next;
} block_t;

static uint8_t  s_heap[PM3_LUA_HEAP_SIZE] __attribute__((aligned(8)));
static block_t *s_head;
static size_t   s_in_use;      // payload bytes currently handed out
static size_t   s_peak;        // high-water mark

void pm3_lua_heap_reset(void) {
    s_head = (block_t *)s_heap;
    s_head->size = PM3_LUA_HEAP_SIZE - HDR;
    s_head->used = 0;
    s_head->prev = NULL;
    s_head->next = NULL;
    s_in_use = 0;
    s_peak = 0;
}

size_t pm3_lua_heap_inuse(void) { return s_in_use; }
size_t pm3_lua_heap_peak(void)  { return s_peak; }
size_t pm3_lua_heap_size(void)  { return PM3_LUA_HEAP_SIZE; }

static void split_block(block_t *b, size_t need) {
    if (b->size >= need + HDR + 8) {
        block_t *n = (block_t *)((uint8_t *)b + HDR + need);
        n->size = b->size - need - HDR;
        n->used = 0;
        n->prev = b;
        n->next = b->next;
        if (n->next) n->next->prev = n;
        b->next = n;
        b->size = need;
    }
}

static void *heap_malloc(size_t want) {
    size_t need = ALIGN8(want ? want : 8);
    for (block_t *b = s_head; b; b = b->next) {
        if (!b->used && b->size >= need) {
            split_block(b, need);
            b->used = 1;
            s_in_use += b->size;
            if (s_in_use > s_peak) s_peak = s_in_use;
            return (uint8_t *)b + HDR;
        }
    }
    return NULL;
}

static void heap_free(void *p) {
    if (!p) return;
    block_t *b = (block_t *)((uint8_t *)p - HDR);
    b->used = 0;
    s_in_use -= b->size;
    // coalesce forward then backward
    if (b->next && !b->next->used) {
        b->size += HDR + b->next->size;
        b->next = b->next->next;
        if (b->next) b->next->prev = b;
    }
    if (b->prev && !b->prev->used) {
        block_t *a = b->prev;
        a->size += HDR + b->size;
        a->next = b->next;
        if (a->next) a->next->prev = a;
    }
}

// Lua allocator: nsize==0 frees; otherwise (re)allocates to nsize.
static void *pm3_lua_alloc(void *ud, void *ptr, size_t osize, size_t nsize) {
    (void)ud;
    if (nsize == 0) {
        heap_free(ptr);
        return NULL;
    }
    if (ptr == NULL) {
        return heap_malloc(nsize);
    }
    block_t *b = (block_t *)((uint8_t *)ptr - HDR);
    if (b->size >= nsize) {
        return ptr;                 // shrink or fit in place
    }
    void *np = heap_malloc(nsize);  // grow: move
    if (np) {
        size_t copy = osize < nsize ? osize : nsize;
        const uint8_t *s = (const uint8_t *)ptr;
        uint8_t *d = (uint8_t *)np;
        for (size_t i = 0; i < copy; i++) d[i] = s[i];
        heap_free(ptr);
    }
    return np;
}

lua_State *pm3_lua_newstate(void) {
    pm3_lua_heap_reset();
    return lua_newstate(pm3_lua_alloc, NULL);
}

int luaopen_pm3(lua_State *L);

void pm3_lua_openlibs(lua_State *L) {
    static const luaL_Reg libs[] = {
        {LUA_GNAME,      luaopen_base},
        {LUA_COLIBNAME,  luaopen_coroutine},
        {LUA_TABLIBNAME, luaopen_table},
        {LUA_STRLIBNAME, luaopen_string},
        {"pm3",          luaopen_pm3},
        {NULL, NULL}
    };
    for (const luaL_Reg *lib = libs; lib->func; lib++) {
        luaL_requiref(L, lib->name, lib->func, 1);
        lua_pop(L, 1);
    }
}
