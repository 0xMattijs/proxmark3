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
// hardnested bitslice crack kernel. One work-item per group of 64 candidate
// states. All work-items test the same encrypted nonce/parity (broadcast as
// 0 or ~0 per bit), so enc_nonce/enc_par are __constant. results[g] holds the
// survivor mask: bit L set means lane L's state passed every parity check.
//
// The inner loop lives in crack_body.inc (shared with the host reference).
// poc.c expands the #include before building, so this works on ICDs that do
// not resolve #include in program source.
#define f20a(a,b,c,d) (((a|b)^(a&d))^(c&((a^b)|d)))
#define f20b(a,b,c,d) (((a&b)|c)^((a^b)&(c|d)))
#define f20c(a,b,c,d,e) ((a|((b|e)&(d^e)))^((a^(b&d))&((c^d)|(b&e))))
#define HN_KS(s) f20c(f20a((s)[47-9],(s)[47-11],(s)[47-13],(s)[47-15]), f20b((s)[47-17],(s)[47-19],(s)[47-21],(s)[47-23]), f20b((s)[47-25],(s)[47-27],(s)[47-29],(s)[47-31]), f20a((s)[47-33],(s)[47-35],(s)[47-37],(s)[47-39]), f20b((s)[47-41],(s)[47-43],(s)[47-45],(s)[47-47]))
#define HN_FB(s) ((s)[47-0]^(s)[47-5]^(s)[47-9]^(s)[47-10]^(s)[47-12]^(s)[47-14]^(s)[47-15]^(s)[47-17]^(s)[47-19]^(s)[47-24]^(s)[47-25]^(s)[47-27]^(s)[47-29]^(s)[47-35]^(s)[47-39]^(s)[47-41]^(s)[47-42]^(s)[47-43])

__kernel void hn_crack(__global const ulong *in,
                       __constant ulong *enc_nonce,
                       __constant ulong *enc_par,
                       __global ulong *results) {
    uint g = get_global_id(0);
    __global const ulong *s0 = in + (ulong)g * 48;
    ulong A[72];
    for (int k = 0; k < 48; k++) A[24 + k] = s0[k];
    ulong RES = ~0UL;
#define BSV ulong
#define ZEROS 0UL
#include "crack_body.inc"
#undef ZEROS
#undef BSV
    results[g] = RES;
}
