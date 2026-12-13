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
// Persistent RAM result buffer for the LF_LUA standalone mode.
//
// A standalone Lua script runs with no host attached, so it cannot stream
// results over USB (and on BWM units the USB TX path stalls while the LF coil
// is driven anyway). Instead a script appends lines here with pm3.log(); the
// buffer is a plain static in RAM, so it survives after the mode returns to the
// main command loop. The host reads it with CMD_LUA_LOG_GET after reconnecting.
// It is not flash, so there is no wear, unlike a SPIFFS file; and not BigBuf,
// which BigBuf_free() would reset between commands.
//-----------------------------------------------------------------------------
#ifndef LUA_PM3LOG_H
#define LUA_PM3LOG_H

#include <stdint.h>
#include <stddef.h>

#define LUA_LOG_SIZE 512   // fits one reply_ng payload on RDV4 (624) and PM5

// drop everything buffered so far
void lua_log_reset(void);

// append len bytes; silently truncates once the buffer is full
void lua_log_append(const char *s, size_t len);

// returns the buffered length and points *out at the buffer start
uint16_t lua_log_get(const uint8_t **out);

#endif
