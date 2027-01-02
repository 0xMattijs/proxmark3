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
#include "fpga_apis.h"       // FpgaWriteConfWord, FPGA_HF_ISO14443A_READER_LISTEN, FPGA_MAJOR_MODE_OFF
#include "iso14443a.h"       // iso14443a_setup, iso14443a_select_card
#include "mifareutil.h"      // mifare_classic_auth/readblock/writeblock, AUTH_FIRST, emlSetMem_xt
#include "mifaresim.h"       // Mifare1ksim
#include "BigBuf.h"          // BigBuf_Clear_EM (emulator memory)
#include "mifare.h"          // iso14a_card_select_t, FLAG_* sim macros (via pm3_cmd.h)
#include "lua_pm3log.h"      // persistent result buffer (pm3.log)

// ---- persistent result buffer --------------------------------------------
// Survives after the standalone mode returns; read by the host via
// CMD_LUA_LOG_GET. See lua_pm3log.h for why RAM rather than SPIFFS or BigBuf.

static uint8_t s_lua_log[LUA_LOG_SIZE];
static uint16_t s_lua_log_len;

void lua_log_reset(void) {
    s_lua_log_len = 0;
}

void lua_log_append(const char *s, size_t len) {
    uint16_t room = LUA_LOG_SIZE - s_lua_log_len;
    if (len > room) len = room;
    for (size_t i = 0; i < len; i++) s_lua_log[s_lua_log_len++] = (uint8_t)s[i];
}

uint16_t lua_log_get(const uint8_t **out) {
    *out = s_lua_log;
    return s_lua_log_len;
}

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

// pm3.log(...) : append one line to the persistent buffer (no USB). Args are
// concatenated tab-separated like print; a newline is added. Read on the host
// with `hw lualog` after the mode exits.
static int l_log(lua_State *L) {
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
    luaL_addchar(&b, '\n');
    luaL_pushresult(&b);
    size_t len;
    const char *s = lua_tolstring(L, -1, &len);
    lua_log_append(s, len);
    lua_pop(L, 1);
    return 0;
}

static int l_log_reset(lua_State *L) {
    (void)L;
    lua_log_reset();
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

// pm3.em410x_sim(id_hi, id_lo [, cycles])  -> emulate an EM410x tag
// id is the plain 40-bit ID (hi = top 8 bits, lo = low 32), same as read/clone.
// cycles = how many times to replay the waveform; -1 (default) = until aborted.
static int l_em410x_sim(lua_State *L) {
    uint32_t idhi = (uint32_t)luaL_checkinteger(L, 1);
    uint32_t idlo = (uint32_t)luaL_checkinteger(L, 2);
    int   cycles = (int)luaL_optinteger(L, 3, -1);
    uint64_t id = ((uint64_t)idhi << 32) | idlo;
    int buflen = construct_EM410x_emul(id);
    SimulateTagLowFrequencyEx(buflen, 0, false, cycles);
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

// ---- HF / MIFARE Classic bindings ----------------------------------------
//
// Lua integers are 32-bit here (LUA_32BITS), so the 48-bit key is passed as a
// 6-byte string and block data as a 16-byte string. Each read/write is
// self-contained (select -> auth -> op -> field off) so a script never has to
// manage card/cipher state. keytype: 0 = key A, 1 = key B.

static uint64_t pm3_key6(const uint8_t *k) {
    uint64_t v = 0;
    for (int i = 0; i < 6; i++) v = (v << 8) | k[i];
    return v;
}

// select the card now on the antenna; returns cuid, or 0 on failure
static uint32_t pm3_14a_select(iso14a_card_select_t *card, uint32_t *cuid) {
    uint8_t uid[10];
    iso14443a_setup(FPGA_HF_ISO14443A_READER_LISTEN);
    if (iso14443a_select_card(uid, card, cuid, true, 0, true) == 0) {
        FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);
        return 0;
    }
    return 1;
}

static int l_hf_init(lua_State *L) {
    (void)L;
    FpgaDownloadAndGo(FPGA_BITSTREAM_HF);
    return 0;
}

static int l_hf_off(lua_State *L) {
    (void)L;
    FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);
    return 0;
}

// pm3.hf14a_select() -> uid string (card.uidlen bytes) | nil
static int l_hf14a_select(lua_State *L) {
    iso14a_card_select_t card;
    uint32_t cuid;
    if (pm3_14a_select(&card, &cuid) == 0) {
        lua_pushnil(L);
        return 1;
    }
    FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);
    lua_pushlstring(L, (const char *)card.uid, card.uidlen);
    return 1;
}

// pm3.mf_rdbl(block, keytype, key6) -> data(16 bytes) | nil, errmsg
static int l_mf_rdbl(lua_State *L) {
    uint8_t block   = (uint8_t)luaL_checkinteger(L, 1);
    uint8_t keytype = (uint8_t)luaL_checkinteger(L, 2);
    size_t klen;
    const uint8_t *k = (const uint8_t *)luaL_checklstring(L, 3, &klen);
    if (klen != 6) return luaL_error(L, "key must be 6 bytes");

    iso14a_card_select_t card;
    uint32_t cuid;
    if (pm3_14a_select(&card, &cuid) == 0) {
        lua_pushnil(L); lua_pushstring(L, "select failed"); return 2;
    }
    struct Crypto1State mpcs = {0, 0};
    if (mifare_classic_auth(&mpcs, cuid, block, keytype, pm3_key6(k), AUTH_FIRST)) {
        FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);
        lua_pushnil(L); lua_pushstring(L, "auth failed"); return 2;
    }
    uint8_t data[16];
    int res = mifare_classic_readblock(&mpcs, block, data);
    FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);
    if (res) {
        lua_pushnil(L); lua_pushstring(L, "read failed"); return 2;
    }
    lua_pushlstring(L, (const char *)data, 16);
    return 1;
}

// pm3.mf_wrbl(block, keytype, key6, data16) -> true | nil, errmsg
static int l_mf_wrbl(lua_State *L) {
    uint8_t block   = (uint8_t)luaL_checkinteger(L, 1);
    uint8_t keytype = (uint8_t)luaL_checkinteger(L, 2);
    size_t klen, dlen;
    const uint8_t *k = (const uint8_t *)luaL_checklstring(L, 3, &klen);
    if (klen != 6) return luaL_error(L, "key must be 6 bytes");
    const uint8_t *d = (const uint8_t *)luaL_checklstring(L, 4, &dlen);
    if (dlen != 16) return luaL_error(L, "data must be 16 bytes");

    iso14a_card_select_t card;
    uint32_t cuid;
    if (pm3_14a_select(&card, &cuid) == 0) {
        lua_pushnil(L); lua_pushstring(L, "select failed"); return 2;
    }
    struct Crypto1State mpcs = {0, 0};
    if (mifare_classic_auth(&mpcs, cuid, block, keytype, pm3_key6(k), AUTH_FIRST)) {
        FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);
        lua_pushnil(L); lua_pushstring(L, "auth failed"); return 2;
    }
    uint8_t buf[16];
    for (int i = 0; i < 16; i++) buf[i] = d[i];
    int res = mifare_classic_writeblock(&mpcs, block, buf);
    FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);
    if (res) {
        lua_pushnil(L); lua_pushstring(L, "write failed"); return 2;
    }
    lua_pushboolean(L, 1);
    return 1;
}

// pm3.mf_eml_clear() -> zero the emulator memory
static int l_mf_eml_clear(lua_State *L) {
    (void)L;
    BigBuf_Clear_EM();
    return 0;
}

// pm3.mf_eml_set(block, data16) -> true | nil, errmsg
static int l_mf_eml_set(lua_State *L) {
    uint16_t block = (uint16_t)luaL_checkinteger(L, 1);
    size_t dlen;
    const uint8_t *d = (const uint8_t *)luaL_checklstring(L, 2, &dlen);
    if (dlen != 16) return luaL_error(L, "data must be 16 bytes");
    uint8_t buf[16];
    for (int i = 0; i < 16; i++) buf[i] = d[i];
    if (emlSetMem_xt(buf, block, 1, 16) != PM3_SUCCESS) {
        lua_pushnil(L); lua_pushstring(L, "block out of bounds"); return 2;
    }
    lua_pushboolean(L, 1);
    return 1;
}

// pm3.mf_eml_get(block) -> data(16 bytes)
static int l_mf_eml_get(lua_State *L) {
    uint16_t block = (uint16_t)luaL_checkinteger(L, 1);
    uint8_t buf[16];
    emlGetMem_xt(buf, block, 1, 16);
    lua_pushlstring(L, (const char *)buf, 16);
    return 1;
}

// pm3.mf_sim([uid4/7/10] [, exit_after_n_reads]) -> simulate a MIFARE Classic 1K
// uid nil: take UID from emulator block 0. Returns on button / N reads.
static int l_mf_sim(lua_State *L) {
    // standalone: keep running after the client exits (CMD_QUIT_SESSION), only the button stops it
    uint16_t flags = FLAG_SIM_NO_HOST_ABORT;
    FLAG_SET_MF_SIZE(flags, MIFARE_1K_MAX_BYTES);
    uint8_t uidbuf[10];
    uint8_t *uidp = NULL;
    if (lua_isnoneornil(L, 1) == 0) {
        size_t ulen;
        const uint8_t *u = (const uint8_t *)luaL_checklstring(L, 1, &ulen);
        if (ulen != 4 && ulen != 7 && ulen != 10)
            return luaL_error(L, "uid must be 4, 7 or 10 bytes");
        for (size_t i = 0; i < ulen; i++) uidbuf[i] = u[i];
        FLAG_SET_UID_IN_DATA(flags, (int)ulen);
        uidp = uidbuf;
    } else {
        FLAG_SET_UID_IN_EMUL(flags);
    }
    uint8_t exitn = (uint8_t)luaL_optinteger(L, 2, 0);
    Mifare1ksim(flags, exitn, uidp, 0, 0);
    return 0;
}

static const luaL_Reg pm3_funcs[] = {
    {"print",        l_print},
    {"log",          l_log},
    {"log_reset",    l_log_reset},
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
    {"em410x_sim",   l_em410x_sim},
    {"em410x_clone", l_em410x_clone},
    {"hf_init",      l_hf_init},
    {"hf_off",       l_hf_off},
    {"hf14a_select", l_hf14a_select},
    {"mf_rdbl",      l_mf_rdbl},
    {"mf_wrbl",      l_mf_wrbl},
    {"mf_eml_clear", l_mf_eml_clear},
    {"mf_eml_set",   l_mf_eml_set},
    {"mf_eml_get",   l_mf_eml_get},
    {"mf_sim",       l_mf_sim},
    {NULL, NULL}
};

int luaopen_pm3(lua_State *L) {
    luaL_newlib(L, pm3_funcs);
    // LED bit constants
    lua_pushinteger(L, LED_A); lua_setfield(L, -2, "LED_A");
    lua_pushinteger(L, LED_B); lua_setfield(L, -2, "LED_B");
    lua_pushinteger(L, LED_C); lua_setfield(L, -2, "LED_C");
    lua_pushinteger(L, LED_D); lua_setfield(L, -2, "LED_D");
    // MIFARE key-type constants
    lua_pushinteger(L, 0); lua_setfield(L, -2, "MF_KEY_A");
    lua_pushinteger(L, 1); lua_setfield(L, -2, "MF_KEY_B");
    return 1;
}
