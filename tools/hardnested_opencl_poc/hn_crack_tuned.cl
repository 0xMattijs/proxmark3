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
// Tuned crack kernel. GPU-specific changes over hn_crack.cl:
//  1. Coalesced input: in[p * ng + g] (bit p of group g).
//  2. Fully unrolled 24-round loop + load, so A[] is indexed by compile-time
//     constants (registers, not dynamically-indexed private memory).
//  3. The bf_core f20b subfunction cache: each f20b feeds f20b_1 eight steps
//     later and f20b_2 sixteen steps later, so after warm-up only one f20b (the
//     one reading the newest bit) is computed per step instead of three.
#define f20a(a,b,c,d) (((a|b)^(a&d))^(c&((a^b)|d)))
#define f20b(a,b,c,d) (((a&b)|c)^((a^b)&(c|d)))
#define f20c(a,b,c,d,e) ((a|((b|e)&(d^e)))^((a^(b&d))&((c^d)|(b&e))))
#define F20A1(s) f20a((s)[47-9],(s)[47-11],(s)[47-13],(s)[47-15])
#define F20B1(s) f20b((s)[47-17],(s)[47-19],(s)[47-21],(s)[47-23])
#define F20B2(s) f20b((s)[47-25],(s)[47-27],(s)[47-29],(s)[47-31])
#define F20A2(s) f20a((s)[47-33],(s)[47-35],(s)[47-37],(s)[47-39])
#define F20B3(s) f20b((s)[47-41],(s)[47-43],(s)[47-45],(s)[47-47])
#define HN_FB(s) ((s)[47-0]^(s)[47-5]^(s)[47-9]^(s)[47-10]^(s)[47-12]^(s)[47-14]^(s)[47-15]^(s)[47-17]^(s)[47-19]^(s)[47-24]^(s)[47-25]^(s)[47-27]^(s)[47-29]^(s)[47-35]^(s)[47-39]^(s)[47-41]^(s)[47-42]^(s)[47-43])

__kernel void hn_crack_tuned(__global const ulong *in, uint ng,
                             __constant ulong *enc_nonce,
                             __constant ulong *enc_par,
                             __global ulong *results) {
    uint g = get_global_id(0);
    ulong A[72];
#pragma unroll
    for (int p = 0; p < 48; p++) A[24 + p] = in[(ulong)p * ng + g];
    ulong RES = ~0UL;
    ulong c2[24], c3[24];
    ulong fb = HN_FB(A + 24);
    c2[0] = F20B2(A + 24);
    c3[0] = F20B3(A + 24);
    ulong ks = f20c(F20A1(A + 24), F20B1(A + 24), c2[0], F20A2(A + 24), c3[0]);
    ulong par = 0UL;
    int wb = 24, pidx = 1;
#pragma unroll
    for (int ks_idx = 23; ks_idx >= 0; --ks_idx) {
        int st = 24 - ks_idx;
        ulong dec = enc_nonce[ks_idx] ^ ks;
        par ^= dec;
        wb--;
        A[wb] = fb ^ dec;
        ulong a1 = F20A1(A + wb), a2 = F20A2(A + wb), b3 = F20B3(A + wb), b1, b2;
        if (ks_idx > 16)      { b1 = F20B1(A + wb); b2 = F20B2(A + wb); c2[st] = b2; c3[st] = b3; }
        else if (ks_idx > 8)  { b1 = c2[st - 8];    b2 = F20B2(A + wb); c2[st] = b2; }
        else if (ks_idx > 0)  { b1 = c2[st - 8];    b2 = c3[st - 16]; }
        else                  { b1 = F20B1(A + wb); b2 = F20B2(A + wb); }
        ks = f20c(a1, b1, b2, a2, b3);
        if ((ks_idx & 7) == 0) {
            ulong dec_par = enc_par[pidx++] ^ ks;
            RES &= ~(par ^ dec_par);
            par = 0UL;
        }
        if (ks_idx != 0) fb = HN_FB(A + wb);
    }
    results[g] = RES;
}
