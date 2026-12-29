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
// hardnested bitslice crack kernel, even/odd split layout - the structure a
// real backend feeds from the craptev1 state lists. Each work-item takes one
// scalar odd state (broadcast across lanes as 0/~0 per bit) and 64 even states
// transposed into lanes, interleaves them into the 48-bit state the way
// crack_states_bitsliced does (odd bits at even indices, even bits at odd
// indices), then runs the shared crack body. results[g] is the survivor mask.
//
// Layouts (24 bits each):
//   odd[k]            : one odd state bit k, broadcast to every lane (0 or ~0) -
//                       models one iteration of bf_core's outer odd-state loop
//   even_in[g*24 + k] : even state bit k of group g, lane L = bit k of even state L
//
// The bf_core even-feedback precompute is dropped (perf only); HN_FB recomputes
// the full feedback from the interleaved state.
#define f20a(a,b,c,d) (((a|b)^(a&d))^(c&((a^b)|d)))
#define f20b(a,b,c,d) (((a&b)|c)^((a^b)&(c|d)))
#define f20c(a,b,c,d,e) ((a|((b|e)&(d^e)))^((a^(b&d))&((c^d)|(b&e))))
#define HN_KS(s) f20c(f20a((s)[47-9],(s)[47-11],(s)[47-13],(s)[47-15]), f20b((s)[47-17],(s)[47-19],(s)[47-21],(s)[47-23]), f20b((s)[47-25],(s)[47-27],(s)[47-29],(s)[47-31]), f20a((s)[47-33],(s)[47-35],(s)[47-37],(s)[47-39]), f20b((s)[47-41],(s)[47-43],(s)[47-45],(s)[47-47]))
#define HN_FB(s) ((s)[47-0]^(s)[47-5]^(s)[47-9]^(s)[47-10]^(s)[47-12]^(s)[47-14]^(s)[47-15]^(s)[47-17]^(s)[47-19]^(s)[47-24]^(s)[47-25]^(s)[47-27]^(s)[47-29]^(s)[47-35]^(s)[47-39]^(s)[47-41]^(s)[47-42]^(s)[47-43])

__kernel void hn_crack_split(__global const ulong *even_in,
                             __constant ulong *odd,
                             __constant ulong *enc_nonce,
                             __constant ulong *enc_par,
                             __global ulong *results) {
    uint g = get_global_id(0);
    __global const ulong *ev = even_in + (ulong)g * 24;
    ulong A[72];
    // interleave: odd bits at even state indices, even bits at odd indices
    for (int p = 0; p < 48; p++) A[24 + p] = (p & 1) ? ev[p >> 1] : odd[p >> 1];
    ulong RES = ~0UL;
#define BSV ulong
#define ZEROS 0UL
#include "crack_body.inc"
#undef ZEROS
#undef BSV
    results[g] = RES;
}
