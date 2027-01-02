//-----------------------------------------------------------------------------
// Copyright (C) Artyom Gnatyuk, 2020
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
// LF emul  -   Very simple mode. Simulate only predefined in low[] IDs
//              Short click - select next slot and start simulation
//-----------------------------------------------------------------------------
#include "standalone.h"
#include "proxmark3_arm.h"
#include "appmain.h"
#include "fpga_apis.h"
#include "fpga_loader.h"
#include "lfops.h"
#include "util.h"
#include "dbprint.h"
#include "ticks_apis.h"
#include "string.h"
#include "BigBuf.h"
#include "commonutil.h"

#define MAX_IND 16 // 4 LEDs - 2^4 combinations

// Predefined IDs must be stored in em4100emul_low[].
static uint64_t em4100emul_low[] = {0x565A1140BE, 0x365A398149, 0x5555555555, 0xFFFFFFFFFF};
static uint8_t em4100emul_slots_count;

void ModInfo(void) {
    DbpString("  LF EM4100 simulator standalone mode");
}

static void LED_Slot(int i) {
    LEDsoff();
    if (em4100emul_slots_count > 4) {
        LED(i % MAX_IND, 0); //binary indication for em4100emul_slots_count > 4
    } else {
        LED(1 << i, 0); //simple indication for em4100emul_slots_count <=4
    }
}

void RunMod(void) {
    StandAloneMode();
    FpgaDownloadAndGo(FPGA_BITSTREAM_LF);
    Dbprintf("[=] >>  LF EM4100 simulator started  <<");

    int selected = 0; //selected slot after start
    em4100emul_slots_count = ARRAYLEN(em4100emul_low);
    for (;;) {
        WDT_HIT();
        if (data_available()) break;

        SpinDelay(100);
        SpinUp(100);
        LED_Slot(selected);
        Dbprintf("Emulating 0x%010llX", em4100emul_low[selected]);
        int buflen = construct_EM410x_emul(em4100emul_low[selected]);
        SimulateTagLowFrequency(buflen, 0, true);

        //Exit! Button hold break
        int button_pressed = BUTTON_HELD(500);
        if (button_pressed == BUTTON_HOLD) {
            Dbprintf("Button hold, Break!");
            LEDsoff();
            Dbprintf("[=] >>  LF EM4100 simulator stopped due to button hold  <<");
            return; // RunMod end
        }
        selected = (selected + 1) % em4100emul_slots_count;
    }
}
