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
// Routines to get sample data from FPGA.
//-----------------------------------------------------------------------------
#include "hfsnoop.h"
#include "proxmark3_arm.h"
#include "BigBuf.h"
#include "fpga_loader.h"
#include "ticks_apis.h"
#include "fpga_apis.h"
#include "dbprint.h"
#include "util.h"
#include "fpga.h"
#include "appmain.h"
#include "cmd.h"
#include "i2c_apis.h"
#include "ant_apis.h"
#include "pm5_power.h"

#ifdef PM5
// the AT32 TI-mode SPI resyncs on every 8-bit frame pulse, so read bytes
static void RAMFUNC optimizedSniff(uint8_t *dest, uint32_t dsize) {
    while (dsize > 0) {
        if (FPGA_SSC_RX_Ready()) {
            *dest++ = (uint8_t)FPGA_SSC_RX_Value();
            dsize--;
        }
    }
}
#else
static void RAMFUNC optimizedSniff(uint16_t *dest, uint32_t dsize) {
    while (dsize > 0) {
        if (FPGA_SSC_RX_Ready()) {
            *dest = (uint16_t)(FPGA_SSC_RX_Value());
            dest++;
            dsize -= sizeof(*dest);
        }
    }
}
#endif

static void RAMFUNC skipSniff(uint8_t *dest, uint32_t dsize, uint8_t skipMode, uint8_t skipRatio) {
    uint32_t accum = (skipMode == HF_SNOOP_SKIP_MIN) ? 0xffffffff : 0;
    uint8_t ratioindx = 0;
#ifdef PM5
    uint8_t lo = 0;
    bool have_lo = false;
#endif
    while (dsize > 0) {
        if (FPGA_SSC_RX_Ready()) {
#ifdef PM5
            // pair up two 8-bit frames
            uint8_t b = (uint8_t)FPGA_SSC_RX_Value();
            if (have_lo == false) {
                lo = b;
                have_lo = true;
                continue;
            }
            have_lo = false;
            volatile uint16_t val = lo | (b << 8);
#else
            volatile uint16_t val = (uint16_t)(FPGA_SSC_RX_Value());
#endif
            switch (skipMode) {
                case HF_SNOOP_SKIP_MAX:
                    if (accum < (val & 0xff))
                        accum = val & 0xff;
                    if (accum < (val >> 8))
                        accum = val >> 8;
                    break;
                case HF_SNOOP_SKIP_MIN:
                    if (accum > (val & 0xff))
                        accum = val & 0xff;
                    if (accum > (val >> 8))
                        accum = val >> 8;
                    break;
                case HF_SNOOP_SKIP_AVG:
                    accum += (val & 0xff) + (val >> 8);
                    break;
                default: { // HF_SNOOP_SKIP_DROP and the rest
                    if (ratioindx == 0)
                        accum = val & 0xff;
                }
            }

            ratioindx++;
            if (ratioindx >= skipRatio) {
                if (skipMode == HF_SNOOP_SKIP_AVG && skipRatio > 0) {
                    accum = accum / (skipRatio * 2);
                    if (accum <= 0xff)
                        *dest = accum;
                    else
                        *dest = 0xff;
                } else {
                    *dest = accum;
                }

                dest++;
                dsize --;
                accum = (skipMode == HF_SNOOP_SKIP_MIN) ? 0xffffffff : 0;
                ratioindx = 0;
            }
        }
    }
}

int HfSniff(uint32_t samplesToSkip, uint32_t triggersToSkip, uint32_t *len, uint8_t skipMode, uint8_t skipRatio) {
    BigBuf_free();
    BigBuf_Clear_ext(false);

    Dbprintf("Skipping first %d sample pairs, Skipping %d triggers", samplesToSkip, triggersToSkip);

    LED_D_ON();

    FpgaDownloadAndGo(FPGA_BITSTREAM_HF);

    SetAdcMuxFor(ADC_MUXSEL_HIPKD);

    // Set up the synchronous serial port
    FpgaSetupSsc(FPGA_MAJOR_MODE_HF_SNIFF);

    // Setting Frame Mode For better performance on high speed data transfer.
#ifdef PM5
    FpgaUpdateFrameMode(8, false, false);
#else
    FpgaUpdateFrameMode(16, false, false);
#endif

    FpgaWriteConfWord(FPGA_MAJOR_MODE_HF_SNIFF);
    SpinDelay(100);

    *len = BigBuf_max_traceLen();
    uint8_t *mem = BigBuf_calloc(*len);
    if (mem == NULL) {
        Dbprintf("Failed to allocate memory");
        FpgaUpdateFrameMode(8, true, true);
        LED_D_OFF();
        FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);
        BigBuf_free();
        *len = 0;
        return PM3_EMALLOC;
    }

    uint32_t trigger_cnt = 0;
    uint16_t r = 0, interval = 0;

    bool aborted = false;
    while (aborted == false) {
        WDT_HIT();

        // cancel w usb command.
        if (interval == 2000) {
            if (data_available()) {
                aborted = true;
                break;
            }

            interval = 0;
        } else {
            interval++;
        }

        // check if trigger is reached
        if (FPGA_SSC_RX_Ready()) {
            r = (uint16_t)FPGA_SSC_RX_Value();

            r = MAX(r & 0xFF, r >> 8);

            // 180 (0xB4) arbitrary value to see if a strong RF field is near.
            if (r > 180) {

                if (++trigger_cnt > triggersToSkip) {
                    break;
                }
            }
        }

        aborted = BUTTON_PRESS();
    }

    if (aborted == false) {

#ifdef PM5
        // one sample per frame
        samplesToSkip *= 2;
#endif
        // skip samples loop
        while (samplesToSkip != 0) {

            if (FPGA_SSC_RX_Ready()) {
                (void)FPGA_SSC_RX_Value();
                samplesToSkip--;
            }
        }

        if (skipMode == 0)
            optimizedSniff((void *)mem, *len);
        else
            skipSniff(mem, *len, skipMode, skipRatio);

        if (g_dbglevel >= DBG_INFO) {
            Dbprintf("Trigger kicked in (%d >= 180)", r);
            Dbprintf("Collected %u samples", *len);
        }
    }

    // Resetting Frame mode (First set in FpgaSetupSsc() function)
    FpgaUpdateFrameMode(8, true, true);
    LED_D_OFF();
    FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);
    BigBuf_free();
    if (aborted) {
        *len = 0;
    }
    return (aborted) ? PM3_EOPABORTED : PM3_SUCCESS;
}

void HfPlotDownload(void) {
    // Two chunk buffers laid back to back in the ToSend buffer. Each one is a
    // download_chunk_t header followed by the samples the DMA writes straight
    // into chunk->data, so a filled buffer is already a complete NG payload and
    // can be handed to reply_ng without a copy.
    // get_tosend() has to come after FpgaDownloadAndGo(): the FPGA loader frees
    // BigBuf and reuses this region for its decompression ring buffer.

    FpgaDownloadAndGo(FPGA_BITSTREAM_HF);

    const size_t stride = sizeof(download_chunk_t) + DOWNLOAD_CHUNK_MAX;   // buffer capacity (max)
    const size_t dl_chunk = reply_ng_max_data_size() - sizeof(download_chunk_t);                // per-frame, FPC-aware

    tosend_t *ts = get_tosend();
    if (ts->buf == NULL || (2 * stride) > TOSEND_BUFFER_SIZE) {
        reply_ng(CMD_FPGAMEM_DOWNLOAD, PM3_EMALLOC, NULL, 0);
        return;
    }

    download_chunk_t *chunk[2] = {
        (download_chunk_t *)ts->buf,
        (download_chunk_t *)(ts->buf + stride)
    };
    uint8_t idx = 0;

    FpgaSetupSsc(FPGA_MAJOR_MODE_HF_GET_TRACE);

    // Arm each transfer for exactly what is still coming.
    // FPGA_TRACE_SIZE is not a multiple of DOWNLOAD_CHUNK_MAX,
    // and the FPGA stops after its Block-RAM is out
    FpgaSetupSscRxDmaSingle(chunk[idx]->data, MIN(FPGA_TRACE_SIZE, dl_chunk));

    FpgaWriteConfWord(FPGA_MAJOR_MODE_HF_GET_TRACE);

    LED_B_ON();
    for (size_t i = 0; i < FPGA_TRACE_SIZE; i += dl_chunk) {

        size_t len = MIN(FPGA_TRACE_SIZE - i, dl_chunk);
        download_chunk_t *this_chunk = chunk[idx];
        idx ^= 1;

        // the whole trace takes ~30 ms, an unconfigured FPGA never sends it
        uint32_t t0 = GetTickCount();
        while (FPGA_SSC_DMA_RX_Done() == false) {
            if (GetTickCountDelta(t0) > 1000) {
                FPGA_SSC_DMA_RX_Disable();
                FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);
                reply_ng(CMD_FPGAMEM_DOWNLOAD, PM3_ETIMEOUT, NULL, 0);
                LED_B_OFF();
                return;
            }
        }

        // The main buf has stopped receiving, so arm the other one first
        size_t next = i + dl_chunk;
        if (next < FPGA_TRACE_SIZE) {
            FPGA_SSC_DMA_RX_Refresh_Single(
                chunk[idx]->data,
                MIN(FPGA_TRACE_SIZE - next, dl_chunk)
            );
        }

        this_chunk->offset = i;
        reply_ng(CMD_FPGAMEM_DOWNLOADED, PM3_SUCCESS, (uint8_t *)this_chunk, sizeof(download_chunk_t) + len);
    }

    FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);

    download_done_t done = {
        .bytes_sent = FPGA_TRACE_SIZE,
        .extra = 0,
    };
    reply_ng(CMD_FPGAMEM_DOWNLOAD, PM3_SUCCESS, (uint8_t *)&done, sizeof(done));
    LED_B_OFF();
}

#if defined(PM5)

// Track HFLED/LFLED on the antenna controller without disturbing the LF
// frequency/Q tuning bits in the same MAP register (read-modify-write).
static void field_detect_set_leds(uint8_t lf, uint8_t hf) {
    uint8_t map = 0;
    if (I2C_BufferRead(&map, 1, PM5_ANT_REG_MAP, PM5_ANT_I2C_ADDR << 1) <= 0) {
        return;
    }
    uint8_t next = map & ~(PM5_ANT_MAP_HF_LED | PM5_ANT_MAP_LF_LED);
    if (hf) next |= PM5_ANT_MAP_HF_LED;
    if (lf) next |= PM5_ANT_MAP_LF_LED;
    if (next != map && I2C_BufferWrite(&next, 1, PM5_ANT_REG_MAP, PM5_ANT_I2C_ADDR << 1)) {
        ant_map_sync(next);
    }
}

// Read one measurement window of the field-detect status stream.  The poll loop
// stays tight (time checked every 2000 iterations) so the ~1.7 MHz SSP stream is
// not lost to SSC overflow.
static void field_detect_window(uint16_t duration_ms, uint8_t *lf_out, uint8_t *hf_out) {
    uint8_t lf = 0, hf = 0;
    uint32_t start = GetTickCount();
    uint16_t interval = 0;
    bool done = false;
    while (done == false) {
        WDT_HIT();
        if (FPGA_SSC_RX_Ready()) {
            uint8_t b = (uint8_t)FPGA_SSC_RX_Value();
            lf |= (b & 0x01);
            hf |= ((b >> 1) & 0x01);
        }
        if (++interval >= 2000) {
            interval = 0;
            if (GetTickCountDelta(start) >= duration_ms) {
                done = true;
            }
        }
    }
    *lf_out = lf;
    *hf_out = hf;
}

// Passive dual-band field detector: arm HF major mode 6 and read the status byte
// it streams over SSP.  bit0 = LF reader field, bit1 = HF reader field.  In
// continuous mode the antenna HFLED/LFLED track the fields live until the button
// is pressed.
int HfFieldDetect(uint8_t threshold, uint16_t duration_ms, bool continuous, uint16_t gap_ms, uint8_t *lf_present, uint8_t *hf_present) {

    FpgaDownloadAndGo(FPGA_BITSTREAM_HF);
    SetAdcMuxFor(ADC_MUXSEL_HIPKD);

    // the detector reuses the HF sniffer's 8-bit SSP framing
    FpgaSetupSsc(FPGA_MAJOR_MODE_HF_SNIFF);
    FpgaUpdateFrameMode(8, false, false);

    FpgaSendCommand(FPGA_CMD_SET_EDGE_DETECT_THRESHOLD, threshold);
    FpgaWriteConfWord(FPGA_MAJOR_MODE_HF_FIELD_DETECT);
    SpinDelay(10);

    uint8_t lf = 0, hf = 0;

    if (continuous) {
        StartTicks();
        I2C_init(true);
        while (BUTTON_PRESS() == false) {
            field_detect_window(duration_ms, &lf, &hf);
            field_detect_set_leds(lf, hf);

            if (gap_ms > 0) {
                // Low-power duty cycle: power the analog unit down via PAN_EN
                // (conf_word[0] in field-detect mode) and halt the core with the
                // power-save WFI until the gap elapses, then re-arm and settle.
                FpgaWriteConfWord(FPGA_MAJOR_MODE_HF_FIELD_DETECT | 1);
                uint32_t gap_start = GetTickCount();
                while (BUTTON_PRESS() == false && GetTickCountDelta(gap_start) < gap_ms) {
                    pm5_power_idle();
                }
                FpgaWriteConfWord(FPGA_MAJOR_MODE_HF_FIELD_DETECT);
                SpinDelay(10);  // let the analog unit settle after power-up
                // Discard one window so a power-up envelope transient is not OR'd
                // into the next real sample as a false HF present.
                uint8_t junk_lf, junk_hf;
                field_detect_window(20, &junk_lf, &junk_hf);
            }
        }
        field_detect_set_leds(0, 0);   // clear the LEDs on exit
    } else {
        field_detect_window(duration_ms, &lf, &hf);
    }

    FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);

    *lf_present = lf;
    *hf_present = hf;
    return PM3_SUCCESS;
}
#endif
