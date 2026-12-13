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
// The "pm3" Lua module: device helpers a script can call. The timing-critical
// RF work stays in the native functions; these bindings only sequence them.
// This PoC set covers the LF read/sim/clone path plus button/LED/timing.
//-----------------------------------------------------------------------------
#include <stdint.h>
#include <stdbool.h>
#include "lua.h"
#include "lauxlib.h"

#include "util.h"            // LED, BUTTON_HELD, LEDsoff, SpinDelay helpers
#include "dbprint.h"
#include "fpga_loader.h"     // FpgaDownloadAndGo
#include "fpga.h"            // FPGA_BITSTREAM_LF
#include "lfops.h"           // lf_hid_watch, CmdHIDsimTAGEx, CopyHIDtoT55x7, ...
#include "ticks_apis.h"      // SpinDelay
#include "proxmark3_arm.h"   // BUTTON_* codes, data_available via util

// ---- core helpers ---------------------------------------------------------

static int l_print(lua_State *L) {
    int n = lua_gettop(L);
    luaL_Buffer b;
    luaL_buffinit(L, &b);
    for (int i = 1; i <= n; i++) {
        size_t len;
        const char *s = luaL_tolstring(L, i, &len);
        luaL_addlstring(&b, s, len);
        lua_pop(L, 1);
        if (i < n) luaL_addchar(&b, '\t');
    }
    luaL_pushresult(&b);
    size_t len;
    const char *s = lua_tolstring(L, -1, &len);
    DbpStringEx(FLAG_LOG, s, len);   // runtime text: DbpString is now literal-only
    lua_pop(L, 1);
    return 0;
}

static int l_delay(lua_State *L) {
    SpinDelay((int)luaL_checkinteger(L, 1));
    return 0;
}

// pm3.button([ms]) -> "hold" | "click" | "none"
static int l_button(lua_State *L) {
    int ms = (int)luaL_optinteger(L, 1, 280);
    int r = BUTTON_HELD(ms);
    lua_pushstring(L, r == BUTTON_HOLD ? "hold" : (r == BUTTON_SINGLE_CLICK ? "click" : "none"));
    return 1;
}

// pm3.led(mask [, ms])
static int l_led(lua_State *L) {
    LED((int)luaL_checkinteger(L, 1), (int)luaL_optinteger(L, 2, 0));
    return 0;
}

static int l_ledsoff(lua_State *L) {
    (void)L;
    LEDsoff();
    return 0;
}

// pm3.host_waiting() -> bool : true if the client sent a command (abort signal)
static int l_host_waiting(lua_State *L) {
    lua_pushboolean(L, data_available());
    return 1;
}

// ---- LF bindings ----------------------------------------------------------

static int l_lf_init(lua_State *L) {
    (void)L;
    FpgaDownloadAndGo(FPGA_BITSTREAM_LF);
    return 0;
}

// pm3.hid_read() -> hi, lo  (blocks until a tag is seen or button/host abort)
static int l_hid_read(lua_State *L) {
    uint32_t hi = 0, lo = 0;
    lf_hid_watch(1, &hi, &lo, true);
    lua_pushinteger(L, (lua_Integer)hi);
    lua_pushinteger(L, (lua_Integer)lo);
    return 2;
}

// pm3.em410x_read() -> hi, lo
static int l_em410x_read(lua_State *L) {
    uint32_t hi = 0;
    uint64_t lo = 0;
    lf_em410x_watch(1, &hi, &lo, true);
    lua_pushinteger(L, (lua_Integer)hi);
    lua_pushinteger(L, (lua_Integer)(lo & 0xFFFFFFFFu));
    return 2;
}

// pm3.hid_sim(hi2, hi, lo [, fmt_long [, cycles]])
static int l_hid_sim(lua_State *L) {
    uint32_t hi2 = (uint32_t)luaL_checkinteger(L, 1);
    uint32_t hi  = (uint32_t)luaL_checkinteger(L, 2);
    uint32_t lo  = (uint32_t)luaL_checkinteger(L, 3);
    uint8_t  fmt = (uint8_t)luaL_optinteger(L, 4, 0);
    int   cycles = (int)luaL_optinteger(L, 5, -1);
    CmdHIDsimTAGEx(hi2, hi, lo, fmt, false, cycles);
    return 0;
}

// pm3.hid_clone(hi2, hi, lo [, fmt_long])  -> writes a T55x7
static int l_hid_clone(lua_State *L) {
    uint32_t hi2 = (uint32_t)luaL_checkinteger(L, 1);
    uint32_t hi  = (uint32_t)luaL_checkinteger(L, 2);
    uint32_t lo  = (uint32_t)luaL_checkinteger(L, 3);
    uint8_t  fmt = (uint8_t)luaL_optinteger(L, 4, 0);
    CopyHIDtoT55x7(hi2, hi, lo, fmt, false, false, true);
    return 0;
}

// pm3.em410x_clone(id_hi, id_lo [, clock [, card]])  -> writes a tag
// card: 1 = T55x7 (default), 2 = EM4x05, 0 = T5555/Q5
static int l_em410x_clone(lua_State *L) {
    uint32_t idhi = (uint32_t)luaL_checkinteger(L, 1);
    uint32_t idlo = (uint32_t)luaL_checkinteger(L, 2);
    uint8_t  clk  = (uint8_t)luaL_optinteger(L, 3, 64);
    uint8_t  card = (uint8_t)luaL_optinteger(L, 4, 1);
    int r = copy_em410x_to_t55xx(card, clk, idhi, idlo, true);
    lua_pushinteger(L, r);
    return 1;
}

static const luaL_Reg pm3_funcs[] = {
    {"print",        l_print},
    {"delay",        l_delay},
    {"button",       l_button},
    {"led",          l_led},
    {"ledsoff",      l_ledsoff},
    {"host_waiting", l_host_waiting},
    {"lf_init",      l_lf_init},
    {"hid_read",     l_hid_read},
    {"em410x_read",  l_em410x_read},
    {"hid_sim",      l_hid_sim},
    {"hid_clone",    l_hid_clone},
    {"em410x_clone", l_em410x_clone},
    {NULL, NULL}
};

int luaopen_pm3(lua_State *L) {
    luaL_newlib(L, pm3_funcs);
    // LED bit constants
    lua_pushinteger(L, LED_A); lua_setfield(L, -2, "LED_A");
    lua_pushinteger(L, LED_B); lua_setfield(L, -2, "LED_B");
    lua_pushinteger(L, LED_C); lua_setfield(L, -2, "LED_C");
    lua_pushinteger(L, LED_D); lua_setfield(L, -2, "LED_D");
    return 1;
}
