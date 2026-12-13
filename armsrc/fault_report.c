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
// Cortex-M (PM5 / AT32) fault capture. The vendor startup aliases the fault
// vectors to an infinite loop, so a fault leaves no trace. These handlers
// capture the fault status and the stacked exception frame into a no-init RAM
// struct that survives the soft reset, then reboot. On the next `hw status`
// the captured fault is printed. AT91 (ARM7TDMI) has no CFSR/HFSR/NVIC, so
// this whole module is PM5-only.
//-----------------------------------------------------------------------------
#include "fault_report.h"

#if defined(PM5)

#include <stdint.h>
#include "dbprint.h"

// System Control Block registers (ARMv7-M), accessed directly to avoid a CMSIS
// dependency the rest of the firmware does not pull in.
#define SCB_AIRCR   (*(volatile uint32_t *)0xE000ED0Cu)
#define SCB_CFSR    (*(volatile uint32_t *)0xE000ED28u)
#define SCB_HFSR    (*(volatile uint32_t *)0xE000ED2Cu)
#define SCB_MMFAR   (*(volatile uint32_t *)0xE000ED34u)
#define SCB_BFAR    (*(volatile uint32_t *)0xE000ED38u)

#define FAULT_MAGIC 0xFA017ED5u

typedef struct {
    uint32_t magic;
    uint32_t cfsr, hfsr, mmfar, bfar;
    uint32_t r0, r1, r2, r3, r12, lr, pc, psr;
    uint32_t exc_return;
} fault_dump_t;

// lives past __bss_end__ so start.c's bss clear does not touch it, and survives
// the soft reset issued below
static volatile fault_dump_t g_fault __attribute__((section(".noinit")));

// Called from the naked handlers with r0 = stacked frame pointer, r1 = EXC_RETURN.
void pm3_fault_capture(uint32_t *frame, uint32_t exc_return);
void pm3_fault_capture(uint32_t *frame, uint32_t exc_return) {
    g_fault.cfsr  = SCB_CFSR;
    g_fault.hfsr  = SCB_HFSR;
    g_fault.mmfar = SCB_MMFAR;
    g_fault.bfar  = SCB_BFAR;
    g_fault.r0  = frame[0];
    g_fault.r1  = frame[1];
    g_fault.r2  = frame[2];
    g_fault.r3  = frame[3];
    g_fault.r12 = frame[4];
    g_fault.lr  = frame[5];
    g_fault.pc  = frame[6];   // faulting instruction
    g_fault.psr = frame[7];
    g_fault.exc_return = exc_return;
    g_fault.magic = FAULT_MAGIC;

    // soft reset via AIRCR.SYSRESETREQ (VECTKEY 0x05FA)
    __asm volatile("dsb");
    SCB_AIRCR = 0x05FA0004u;
    __asm volatile("dsb");
    for (;;) {}
}

// The fault vectors themselves live in common_arm/sys/sys_hw_at32.c (naked
// shims that pass the stacked frame pointer and EXC_RETURN into the function
// above), so the handler symbols stay owned by the platform file.

void fault_report_print(void) {
    if (g_fault.magic != FAULT_MAGIC) {
        return;
    }
    Dbprintf(_RED_("[!] Captured fault from previous run:"));
    Dbprintf("    PC=%08x LR=%08x PSR=%08x EXC_RET=%08x",
             g_fault.pc, g_fault.lr, g_fault.psr, g_fault.exc_return);
    Dbprintf("    CFSR=%08x HFSR=%08x MMFAR=%08x BFAR=%08x",
             g_fault.cfsr, g_fault.hfsr, g_fault.mmfar, g_fault.bfar);

    uint32_t c = g_fault.cfsr;
    // UsageFault (CFSR bits 16-25)
    if (c & (1u << 25)) DbpString("    UsageFault: DIVBYZERO");
    if (c & (1u << 24)) DbpString("    UsageFault: UNALIGNED");
    if (c & (1u << 19)) DbpString("    UsageFault: NOCP (coprocessor/FPU disabled)");
    if (c & (1u << 18)) DbpString("    UsageFault: INVPC");
    if (c & (1u << 17)) DbpString("    UsageFault: INVSTATE");
    if (c & (1u << 16)) DbpString("    UsageFault: UNDEFINSTR");
    // BusFault (CFSR bits 8-15)
    if (c & (1u << 15)) DbpString("    BusFault: BFARVALID");
    if (c & (1u << 10)) DbpString("    BusFault: IMPRECISERR");
    if (c & (1u << 9))  DbpString("    BusFault: PRECISERR (bad data access, BFAR valid)");
    if (c & (1u << 8))  DbpString("    BusFault: IBUSERR (bad instruction fetch)");
    // MemManage (CFSR bits 0-7)
    if (c & (1u << 7))  DbpString("    MemManage: MMARVALID");
    if (c & (1u << 1))  DbpString("    MemManage: DACCVIOL");
    if (c & (1u << 0))  DbpString("    MemManage: IACCVIOL");
    if (g_fault.hfsr & (1u << 30)) DbpString("    HardFault: FORCED (escalated)");

    g_fault.magic = 0;   // report once
}

#endif // PM5
