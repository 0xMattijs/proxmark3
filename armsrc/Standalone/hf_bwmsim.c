//-----------------------------------------------------------------------------
// Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// See LICENSE.txt for the text of the license.
//-----------------------------------------------------------------------------
// PM5: simulate the MIFARE Classic 1K dump stored on the BWM (`pm5 bwm dump`).
// The BWM drives it: it loads the dump into emulator memory and starts the
// simulation over the local endpoint. Press the button to stop the simulation.
//-----------------------------------------------------------------------------
#include "standalone.h"
#include "proxmark3_arm.h"
#include "appmain.h"
#include "util.h"
#include "dbprint.h"
#include "ticks_apis.h"
#ifdef WITH_BWM_FORWARD
#include "bwm_forward.h"
#include "bwm_wifi.h"
#endif

void ModInfo(void) {
    DbpString("  HF - simulate the MIFARE Classic 1K dumps stored on the BWM, one per press (PM5)");
}

void RunMod(void) {
    StandAloneMode();
#ifdef WITH_BWM_FORWARD
    while (BUTTON_PRESS()) {   // a held button would stall the main loop and end the sim
        WDT_HIT();
    }
    bwm_dump_info_t info;
    if (bwm_fwd_local() && (bwm_esp_dump_ctl(BWM_DUMP_ACTION_INFO, 0, &info) == PM3_SUCCESS) && info.stored) {
        for (int i = 0; i <= info.active; i++) {   // slot + 1 blinks; before the start, the sim takes over the LEDs
            LED_A_ON();
            SpinDelay(150);
            LED_A_OFF();
            SpinDelay(150);
        }
        bwm_local_handover();
        if (bwm_esp_run_sequence(1, BWM_SLOT_NEXT) == PM3_SUCCESS) {
            Dbprintf("BWM sequence 1 started on slot %u", info.active);
            return;   // the main loop serves the BWM's commands
        }
    }
    Dbprintf("BWM can't run sequence 1 (no BWM firmware support, or no stored dump)");
#else
    Dbprintf("needs a PM5 with BWM");
#endif
    for (int i = 0; i < 3; i++) {
        LED_D_ON();
        SpinDelay(150);
        LED_D_OFF();
        SpinDelay(150);
    }
}
