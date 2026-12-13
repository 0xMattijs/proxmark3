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
// Single-precision float helpers the Lua core needs. This bare-metal toolchain
// ships no libm, so provide just the referenced functions. These target Lua's
// needs (floor/ceil for int conversion, frexp for float hashing, fmod/pow for
// the arithmetic operators), not full IEEE edge-case conformance.
//-----------------------------------------------------------------------------
#include <stdint.h>

#define F_2P23  8388608.0f   // 2^23: every float at or above this is integral

float fabsf(float x) {
    union { float f; uint32_t u; } v = { x };
    v.u &= 0x7FFFFFFFu;
    return v.f;
}

float truncf(float x) {
    if (!(fabsf(x) < F_2P23)) return x;   // also covers NaN/inf
    return (float)(int32_t)x;             // |x| < 2^23 < 2^31, safe cast
}

float floorf(float x) {
    float t = truncf(x);
    return (t > x) ? t - 1.0f : t;
}

float ceilf(float x) {
    float t = truncf(x);
    return (t < x) ? t + 1.0f : t;
}

float ldexpf(float x, int n) {
    while (n > 0) { x *= 2.0f; n--; }
    while (n < 0) { x *= 0.5f; n++; }
    return x;
}

// returns m in [0.5,1) with x = m * 2^(*e); 0/NaN/inf pass through with *e=0
float frexpf(float x, int *e) {
    *e = 0;
    float a = fabsf(x);
    if (a == 0.0f || !(a < 3.4e38f)) return x;   // 0, NaN, inf
    int ee = 0;
    while (a >= 1.0f) { a *= 0.5f; ee++; }
    while (a < 0.5f)  { a *= 2.0f; ee--; }
    *e = ee;
    return (x < 0.0f) ? -a : a;
}

float fmodf(float x, float y) {
    if (y == 0.0f) return x * 0.0f;       // NaN
    float q = truncf(x / y);
    return x - q * y;
}

// natural log via m*2^k reduction and an atanh series on (m-1)/(m+1)
static float pm3_lnf(float x) {
    int k;
    float m = frexpf(x, &k);              // m in [0.5,1)
    // bring m into [sqrt(0.5), sqrt(2)) to speed convergence
    if (m < 0.70710678f) { m *= 2.0f; k -= 1; }
    float z = (m - 1.0f) / (m + 1.0f);
    float z2 = z * z;
    // ln(m) = 2*(z + z^3/3 + z^5/5 + z^7/7 + z^9/11...)
    float sum = z, term = z;
    for (int i = 3; i <= 15; i += 2) {
        term *= z2;
        sum += term / (float)i;
    }
    const float LN2 = 0.69314718f;
    return 2.0f * sum + (float)k * LN2;
}

// e^x via k = round(x/ln2), r = x - k*ln2 in [-ln2/2, ln2/2], then a short series
static float pm3_expf(float x) {
    const float LN2 = 0.69314718f, INV_LN2 = 1.44269504f;
    int k = (int)(x * INV_LN2 + (x < 0 ? -0.5f : 0.5f));
    float r = x - (float)k * LN2;
    float term = 1.0f, sum = 1.0f;
    for (int i = 1; i <= 8; i++) {
        term *= r / (float)i;
        sum += term;
    }
    return ldexpf(sum, k);                 // sum * 2^k
}

float powf(float b, float e) {
    // exact integer-exponent path (covers the common cases, any sign of b)
    if (e == truncf(e) && fabsf(e) < 2.0e9f) {
        int n = (int)e;
        int neg = n < 0;
        if (neg) n = -n;
        float r = 1.0f, bb = b;
        while (n) {
            if (n & 1) r *= bb;
            bb *= bb;
            n >>= 1;
        }
        return neg ? 1.0f / r : r;
    }
    if (b <= 0.0f) return 0.0f;             // fractional power of non-positive: unsupported
    return pm3_expf(e * pm3_lnf(b));
}
