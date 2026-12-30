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
// User API
//-----------------------------------------------------------------------------

#include "pm3.h"

#include <stdlib.h>
#include <string.h>

#include "proxmark3.h"
#include "cmdmain.h"
#include "ui.h"
#include "usart_defs.h"
#include "util_posix.h"
#include "comms.h"
#include "preferences.h"
#include "flash.h"

pm3_device_t *pm3_open(const char *port) {
    pm3_init();
    preferences_load();

    if (port == NULL) {
        // Offline, as the client without -p. `hw connect -p <port>` can connect later.
        if (g_session.current_device == NULL) {
            g_session.current_device = calloc(1, sizeof(pm3_device_t));
            if (g_session.current_device == NULL) {
                PrintAndLogEx(ERR, "Failed to allocate memory for pm3_device_t");
                return NULL;
            }
            g_session.current_device->g_conn = &g_conn;
        }
        PrintAndLogEx(INFO, _RED_("OFFLINE") " mode");
        return g_session.current_device;
    }

    bool new_dev = (g_session.current_device == NULL);
    OpenProxmark(&g_session.current_device, port, false, 20, false, USART_BAUD_RATE);
    if (g_session.pm3_present && (TestProxmark(g_session.current_device) != PM3_SUCCESS)) {
        PrintAndLogEx(ERR, _RED_("ERROR:") " cannot communicate with the Proxmark3\n");
        CloseProxmark(g_session.current_device);
    }

    // A library must not exit() its host: report the failure instead
    if (g_session.pm3_present == false) {
        // drop what the failed open left behind, so pm3_get_current_dev() can't return it
        if (new_dev) {
            free(g_session.current_device);
            g_session.current_device = NULL;
        }
        memset(g_conn.serial_port_name, 0, sizeof(g_conn.serial_port_name));
        return NULL;
    }
    // For now, there is no real device context:
    return g_session.current_device;
}

void pm3_close(pm3_device_t *dev) {
    if (dev == NULL) {
        return;
    }
    // Clean up the port
    if (g_session.pm3_present) {
        clearCommandBuffer();
        SendCommandNG(CMD_QUIT_SESSION, NULL, 0);
        msleep(100); // Make sure command is sent before killing client
        CloseProxmark(dev);
    }
    free_grabber();
}

int pm3_console(pm3_device_t *dev, const char *cmd, bool capture, bool quiet) {
    // For now, there is no real device context:
    (void) dev;
    uint8_t prev_printAndLog = g_printAndLog;
    if (capture) {
        g_printAndLog |= PRINTANDLOG_GRAB;
    }
    if (quiet) {
        g_printAndLog &= ~PRINTANDLOG_PRINT;
    }
    int ret = CommandReceived(cmd);
    g_printAndLog = prev_printAndLog;
    return ret;
}

bool pm3_send_command_ng(pm3_device_t *dev, unsigned int cmd, const unsigned char *data, size_t len) {
    (void) dev;
    // return false in the main cases SendCommandNG() silently drops: offline or
    // over the negotiated max (a dead comm thread with pending TX is not caught)
    if (g_session.pm3_present == false) {
        return false;
    }
    if (len > g_conn.max_cmd_data_size) {
        return false;
    }
    clearCommandBuffer();
    SendCommandNG((uint16_t)cmd, (uint8_t *)data, len);
    return true;
}

void pm3_wait_for_response_timeout(pm3_device_t *dev, unsigned int cmd, size_t ms_timeout,
                                   unsigned char **resp_out, size_t *resp_len) {
    (void) dev;
    *resp_out = NULL;
    *resp_len = 0;

    PacketResponseNG resp;
    if (WaitForResponseTimeout(cmd, &resp, ms_timeout) == false) {
        // timeout: hand back an empty buffer, still a valid free() target
        *resp_out = calloc(1, 1);
        return;
    }

    // cmd (2, LE), status (1), then length data bytes
    size_t n = 2 + 1 + resp.length;
    unsigned char *buf = calloc(1, n);
    if (buf == NULL) {
        // don't mask OOM as a plain timeout
        PrintAndLogEx(ERR, "pm3_wait_for_response_timeout: out of memory for %zu bytes", n);
        *resp_out = calloc(1, 1);
        return;
    }
    buf[0] = resp.cmd & 0xFF;
    buf[1] = (resp.cmd >> 8) & 0xFF;
    buf[2] = (unsigned char)resp.status;  // status is int8_t, one byte, no loss
    memcpy(buf + 3, resp.data.asBytes, resp.length);
    *resp_out = buf;
    *resp_len = n;
}

int pm3_console_stream(pm3_device_t *dev, const char *cmd, pm3_output_cb_t cb, void *ctx, bool quiet) {
    // For now, there is no real device context:
    (void) dev;
    if (cb == NULL) {
        return PM3_EINVARG;
    }

    uint8_t prev_printAndLog = g_printAndLog;
    output_cb_t prev_cb = NULL;
    void *prev_ctx = NULL;
    SetOutputCallback(cb, ctx, &prev_cb, &prev_ctx);
    // grabbing would take the output from cb
    g_printAndLog &= ~PRINTANDLOG_GRAB;
    if (quiet) {
        g_printAndLog &= ~PRINTANDLOG_PRINT;
    }
    int ret = CommandReceived(cmd);
    SetOutputCallback(prev_cb, prev_ctx, NULL, NULL);
    g_printAndLog = prev_printAndLog;
    return ret;
}

const char *pm3_name_get(pm3_device_t *dev) {
    return dev->g_conn->serial_port_name;
}

const char *pm3_grabbed_output_get(pm3_device_t *dev) {
    if (g_grabbed_output.ptr != NULL) {
        char *tmp = g_grabbed_output.ptr;
        tmp[g_grabbed_output.idx] = 0;
        g_grabbed_output.idx = 0;
        g_grabbed_output.size = 0;
        return tmp;
    } else {
        return "";
    }
}

pm3_device_t *pm3_get_current_dev(void) {
    return g_session.current_device;
}

int pm3_flash(const char *port, const char *const *images, int nimages,
              bool unlock_bootloader, bool force) {
    if ((port == NULL) || (images == NULL) || (nimages < 1) || (nimages > FLASH_MAX_FILES)) {
        return PM3_EINVARG;
    }

    const char *files[FLASH_MAX_FILES] = {0};
    for (int i = 0; i < nimages; ++i) {
        if (images[i] == NULL) {
            return PM3_EINVARG;
        }
        files[i] = images[i];
    }

    // Don't send CMD_QUIT_SESSION — we're about to reset into bootrom.
    if (g_session.pm3_present) {
        CloseProxmark(g_session.current_device);
    }
    return flash_pm3((char *)port, (uint8_t)nimages, files, unlock_bootloader, force, true, true);
}
