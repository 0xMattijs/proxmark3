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
// Cortex-M fault capture (PM5 only). See fault_report.c.
//-----------------------------------------------------------------------------
#ifndef __FAULT_REPORT_H
#define __FAULT_REPORT_H

#if defined(PM5)
// Print and clear a fault captured before the last reset. No-op if none.
void fault_report_print(void);
#else
static inline void fault_report_print(void) {}
#endif

#endif
