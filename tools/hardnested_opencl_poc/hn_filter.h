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
// Crypto1 bitsliced filter + feedback, extracted from
// client/deps/hardnested/hardnested_bf_core.c for a correctness harness.
// The macros are pure bitwise, so they run identically on a scalar bit (uint)
// and on a 64-lane OpenCL ulong. Keep this file in sync with bf_core.c.
#ifndef HN_FILTER_H
#define HN_FILTER_H

#define f20a(a,b,c,d) (((a|b)^(a&d))^(c&((a^b)|d)))
#define f20b(a,b,c,d) (((a&b)|c)^((a^b)&(c|d)))
#define f20c(a,b,c,d,e) ((a|((b|e)&(d^e)))^((a^(b&d))&((c^d)|(b&e))))

// Keystream bit from the 20 filter taps of a 48-bit state s[0..47].
// Index convention matches bf_core: it reads s[47 - n].
#define HN_KS(s) \
    f20c(f20a((s)[47-9],  (s)[47-11], (s)[47-13], (s)[47-15]), \
         f20b((s)[47-17], (s)[47-19], (s)[47-21], (s)[47-23]), \
         f20b((s)[47-25], (s)[47-27], (s)[47-29], (s)[47-31]), \
         f20a((s)[47-33], (s)[47-35], (s)[47-37], (s)[47-39]), \
         f20b((s)[47-41], (s)[47-43], (s)[47-45], (s)[47-47]))

// LFSR feedback bit (the tap set bf_core XORs when ks_idx != 0).
#define HN_FB(s) \
    ((s)[47-0]  ^ (s)[47-5]  ^ (s)[47-9]  ^ (s)[47-10] ^ (s)[47-12] ^ (s)[47-14] ^ \
     (s)[47-15] ^ (s)[47-17] ^ (s)[47-19] ^ (s)[47-24] ^ (s)[47-25] ^ (s)[47-27] ^ \
     (s)[47-29] ^ (s)[47-35] ^ (s)[47-39] ^ (s)[47-41] ^ (s)[47-42] ^ (s)[47-43])

#endif
