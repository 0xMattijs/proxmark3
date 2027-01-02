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
// Standalone mode that runs a Lua script from SPIFFS.
//
// The script name comes from the `hw standalone -b <name>` argument (copied
// into emulator memory by the CMD_STANDALONE handler), else a built-in
// default. The file read is "lua/<name>.lua". Scripts are loaded as source
// only (never precompiled bytecode) via luaL_loadbuffer.
//-----------------------------------------------------------------------------
#include "standalone.h"
#include "proxmark3_arm.h"
#include "appmain.h"
#include "dbprint.h"
#include "util.h"
#include "BigBuf.h"
#include "spiffs.h"
#include "string.h"

#include "lua.h"
#include "lauxlib.h"
#include "lua_pm3log.h"

lua_State *pm3_lua_newstate(void);
void pm3_lua_openlibs(lua_State *L);
size_t pm3_lua_heap_peak(void);

#define LF_LUA_DEFAULT  "samyrun"
#define LF_LUA_MAXSCRIPT 16384
#define LF_LUA_NAME_MAX  10      // standalone_t.mode

void ModInfo(void) {
    DbpString("  LF_LUA - run a Lua script from SPIFFS (lua/<name>.lua)");
}

void RunMod(void) {
    StandAloneMode();
    Dbprintf("[=] LF_LUA standalone - on-device Lua");

    lua_log_reset();   // each run starts with an empty pm3.log() buffer

    // script name: from the standalone arg in EM memory, else the default
    const char *bb = (const char *)BigBuf_get_EM_addr();
    char name[24];
    if (bb[0] >= 'a' && bb[0] <= 'z') {
        uint8_t i = 0;
        while (i < LF_LUA_NAME_MAX && bb[i] > ' ') { name[i] = bb[i]; i++; }
        name[i] = '\0';
    } else {
        strncpy(name, LF_LUA_DEFAULT, sizeof(name));
        name[sizeof(name) - 1] = '\0';
    }

    char path[40];
    int pn = 0;
    const char *pre = "lua/";
    for (const char *p = pre; *p; p++) path[pn++] = *p;
    for (const char *p = name; *p; p++) path[pn++] = *p;
    const char *suf = ".lua";
    for (const char *p = suf; *p; p++) path[pn++] = *p;
    path[pn] = '\0';

    rdv40_spiffs_lazy_mount();
    if (exists_in_spiffs(path) == false) {
        Dbprintf(_RED_("[!] script not found: %s"), path);
        return;
    }
    uint32_t size = size_in_spiffs(path);
    if (size == 0 || size > LF_LUA_MAXSCRIPT) {
        Dbprintf(_RED_("[!] bad script size: %u"), size);
        return;
    }

    uint8_t *buf = BigBuf_malloc(size + 1);
    if (buf == NULL) {
        Dbprintf(_RED_("[!] out of BigBuf for script"));
        return;
    }
    rdv40_spiffs_read_as_filetype(path, buf, size, RDV40_SPIFFS_SAFETY_SAFE);
    buf[size] = '\0';
    Dbprintf("[=] loaded %s (%u bytes)", path, size);

    lua_State *L = pm3_lua_newstate();
    if (L == NULL) {
        Dbprintf(_RED_("[!] lua state alloc failed"));
        BigBuf_free();
        return;
    }
    pm3_lua_openlibs(L);

    int rc = luaL_loadbuffer(L, (const char *)buf, size, "=script");
    if (rc != LUA_OK) {
        Dbprintf(_RED_("[!] load error: %s"), lua_tostring(L, -1));
    } else {
        rc = lua_pcall(L, 0, 0, 0);
        if (rc != LUA_OK) {
            Dbprintf(_RED_("[!] run error: %s"), lua_tostring(L, -1));
        }
    }
    Dbprintf("[=] lua done (heap peak %u bytes)", (unsigned)pm3_lua_heap_peak());

    lua_close(L);
    BigBuf_free();
    LEDsoff();
}
