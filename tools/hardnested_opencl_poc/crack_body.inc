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
// Bitsliced crack inner loop, ported from crack_states_bitsliced in
// client/deps/hardnested/hardnested_bf_core.c. Keep in sync with it.
//
// The includer provides: an array A[72] with the 48-bit state preloaded at
// A[24..71] (A[24+k] = state bit k), the broadcast inputs enc_nonce[24] and
// enc_par[4], a survivor accumulator RES, and the macros BSV (lane type) and
// ZEROS (an all-zero BSV). HN_KS/HN_FB come from hn_filter.h (host) or the
// kernel's own copy. The bf_core reuse optimisations (common-bits replay and
// the f20b subfunction cache) are dropped here: they are perf only and do not
// change the result.
//
// Define HN_GEN to run the loop in reverse as a generator: instead of checking
// the parity bytes it writes into enc_par[] the exact parities that make this
// state survive. Used by the host to plant a known-good state.
    BSV fb = HN_FB(A + 24);              // feedback of the loaded state
    BSV ks = HN_KS(A + 24);              // first keystream bit
    BSV par = ZEROS;
    int wb = 24;                         // write cursor; window is A[wb..wb+47]
    int pidx = 1;                        // first checked parity = 2nd nonce byte
    for (int ks_idx = 23; ks_idx >= 0; --ks_idx) {
        BSV dec = enc_nonce[ks_idx] ^ ks;   // decrypt one nonce bit
        par ^= dec;                         // accumulate its real parity
        wb--;
        A[wb] = fb ^ dec;                   // shift the decrypted bit in
        ks = HN_KS(A + wb);
        if ((ks_idx & 7) == 0) {            // nonce byte boundary
#ifdef HN_GEN
            enc_par[pidx++] = par ^ ks;     // parity that makes this state pass
#else
            BSV dec_par = enc_par[pidx++] ^ ks;
            RES &= ~(par ^ dec_par);        // keep lanes where real == decrypted
#endif
            par = ZEROS;
        }
        if (ks_idx != 0) {
            fb = HN_FB(A + wb);
        }
    }
