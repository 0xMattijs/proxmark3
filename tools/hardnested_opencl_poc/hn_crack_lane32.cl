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
// 32-bit-lane crack kernel: identical math to hn_crack_tuned.cl but packs 32
// candidate states per work-item in a uint instead of 64 in a ulong. RDNA2 (and
// most GPUs) execute 32-bit integer ALU natively and split 64-bit ops into two,
// so this trades half the lanes-per-item for native-width ops and ~half the
// private-memory / register footprint (A[72] is 288 B here vs 576 B). The host
// launches twice the work-items to cover the same state count.
#define f20a(a,b,c,d) (((a|b)^(a&d))^(c&((a^b)|d)))
#define f20b(a,b,c,d) (((a&b)|c)^((a^b)&(c|d)))
#define f20c(a,b,c,d,e) ((a|((b|e)&(d^e)))^((a^(b&d))&((c^d)|(b&e))))
#define F20A1(s) f20a((s)[47-9],(s)[47-11],(s)[47-13],(s)[47-15])
#define F20B1(s) f20b((s)[47-17],(s)[47-19],(s)[47-21],(s)[47-23])
#define F20B2(s) f20b((s)[47-25],(s)[47-27],(s)[47-29],(s)[47-31])
#define F20A2(s) f20a((s)[47-33],(s)[47-35],(s)[47-37],(s)[47-39])
#define F20B3(s) f20b((s)[47-41],(s)[47-43],(s)[47-45],(s)[47-47])
#define HN_FB(s) ((s)[47-0]^(s)[47-5]^(s)[47-9]^(s)[47-10]^(s)[47-12]^(s)[47-14]^(s)[47-15]^(s)[47-17]^(s)[47-19]^(s)[47-24]^(s)[47-25]^(s)[47-27]^(s)[47-29]^(s)[47-35]^(s)[47-39]^(s)[47-41]^(s)[47-42]^(s)[47-43])

__kernel void hn_crack_lane32(__global const uint *in, uint ng,
                              __constant uint *enc_nonce,
                              __constant uint *enc_par,
                              __global uint *results) {
    uint g = get_global_id(0);
    uint A[72];
#pragma unroll
    for (int p = 0; p < 48; p++) A[24 + p] = in[(ulong)p * ng + g];
    uint RES = ~0U;
    uint c2[24], c3[24];
    uint fb = HN_FB(A + 24);
    c2[0] = F20B2(A + 24);
    c3[0] = F20B3(A + 24);
    uint ks = f20c(F20A1(A + 24), F20B1(A + 24), c2[0], F20A2(A + 24), c3[0]);
    uint par = 0U;
    int wb = 24, pidx = 1;
#pragma unroll
    for (int ks_idx = 23; ks_idx >= 0; --ks_idx) {
        int st = 24 - ks_idx;
        uint dec = enc_nonce[ks_idx] ^ ks;
        par ^= dec;
        wb--;
        A[wb] = fb ^ dec;
        uint a1 = F20A1(A + wb), a2 = F20A2(A + wb), b3 = F20B3(A + wb), b1, b2;
        if (ks_idx > 16)      { b1 = F20B1(A + wb); b2 = F20B2(A + wb); c2[st] = b2; c3[st] = b3; }
        else if (ks_idx > 8)  { b1 = c2[st - 8];    b2 = F20B2(A + wb); c2[st] = b2; }
        else if (ks_idx > 0)  { b1 = c2[st - 8];    b2 = c3[st - 16]; }
        else                  { b1 = F20B1(A + wb); b2 = F20B2(A + wb); }
        ks = f20c(a1, b1, b2, a2, b3);
        if ((ks_idx & 7) == 0) {
            uint dec_par = enc_par[pidx++] ^ ks;
            RES &= ~(par ^ dec_par);
            par = 0U;
        }
        if (ks_idx != 0) fb = HN_FB(A + wb);
    }
    results[g] = RES;
}
