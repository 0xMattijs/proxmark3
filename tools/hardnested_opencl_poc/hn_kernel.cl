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
// hardnested bitslice PoC kernel.
// Each work-item processes 64 candidate states bitsliced into ulong lanes.
// in : 48 ulongs per group (bit position p, lane L = bit p of state L)
// out: ks (ulong) and fb (ulong), lane L = that state's filter / feedback bit.
#define f20a(a,b,c,d) (((a|b)^(a&d))^(c&((a^b)|d)))
#define f20b(a,b,c,d) (((a&b)|c)^((a^b)&(c|d)))
#define f20c(a,b,c,d,e) ((a|((b|e)&(d^e)))^((a^(b&d))&((c^d)|(b&e))))

__kernel void hn_filter(__global const ulong *in,
                        __global ulong *ks_out,
                        __global ulong *fb_out)
{
    uint g = get_global_id(0);
    __global const ulong *s0 = in + (ulong)g * 48;
    ulong s[48];
    for (int i = 0; i < 48; i++) s[i] = s0[i];

    ks_out[g] =
        f20c(f20a(s[47-9],  s[47-11], s[47-13], s[47-15]),
             f20b(s[47-17], s[47-19], s[47-21], s[47-23]),
             f20b(s[47-25], s[47-27], s[47-29], s[47-31]),
             f20a(s[47-33], s[47-35], s[47-37], s[47-39]),
             f20b(s[47-41], s[47-43], s[47-45], s[47-47]));

    fb_out[g] =
        s[47-0]  ^ s[47-5]  ^ s[47-9]  ^ s[47-10] ^ s[47-12] ^ s[47-14] ^
        s[47-15] ^ s[47-17] ^ s[47-19] ^ s[47-24] ^ s[47-25] ^ s[47-27] ^
        s[47-29] ^ s[47-35] ^ s[47-39] ^ s[47-41] ^ s[47-42] ^ s[47-43];
}
