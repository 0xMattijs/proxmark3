# hardnested OpenCL PoC

Correctness harnesses for a GPU/OpenCL backend to the MIFARE Classic *hardnested*
brute force in `client/deps/hardnested/hardnested_bf_core.c`.

## What it validates

A GPU backend has to port two things from `hardnested_bf_core.c` and get them
bit-exact: the bitsliced Crypto1 filter network (`f20a/f20b/f20c`) with the LFSR
feedback taps, and the parity-elimination inner loop of
`crack_states_bitsliced`. This tool checks both, 64 lanes wide, against an
independent **scalar** (one-bit-per-state) reference:

- **Test 1 - filter.** `hn_kernel.cl` runs one filter + feedback step on 64
  bitsliced states per work-item. Compared against `HN_KS`/`HN_FB` (in
  `hn_filter.h`) evaluated one scalar bit at a time, over 262144 random states.
- **Test 2 - crack.** `hn_crack.cl` runs the full 24-nonce-bit loop with the
  per-byte parity checks, producing a survivor mask. The loop body lives in
  `crack_body.inc`, shared verbatim with the scalar reference in `poc.c`, so the
  test isolates the bitslice/transpose/lane handling. One encrypted nonce and
  its parity set are broadcast to every lane - the real crack scenario of many
  candidate states against the same nonces. A known survivor is planted with the
  `HN_GEN` generator path (same body, run in reverse to synthesise the parities
  that make a chosen state pass) and must survive the kernel.
- **Test 3 - split layout.** `hn_crack_split.cl` feeds the same crack body the
  way a real backend does from the `craptev1` state lists: one scalar **odd**
  state broadcast across all lanes (one iteration of `crack_states_bitsliced`'s
  outer loop) and 64 **even** states transposed into lanes, interleaved into the
  48-bit state (odd bits at even indices, even bits at odd indices). It checks
  the interleave/transpose against the scalar reference, with a planted
  survivor. The `bf_core` even-feedback precompute is dropped (perf only).
- **Test 4 - crapto1 grounding.** Runs the filter kernel and checks its
  keystream output against crapto1's canonical `filter()` (from
  `common/crapto1`, used header-only) over 262144 states. This anchors the
  OpenCL port to the reference Crypto1 cipher, not just to the macros copied
  from `hardnested_bf_core.c`: the port's keystream is `filter(odd)` exactly.
- **Test 5 - tuned kernel.** `hn_crack_tuned.cl` is the performance-oriented
  crack kernel (coalesced input, fully unrolled loop, bf_core's f20b
  subfunction cache). Checked for the identical survivor mask as the scalar
  reference, with a planted survivor.

It is **correctness only** - no perf tuning, no key recovery. The reuse
optimisations in `bf_core` (common-bits replay, the `f20b` subfunction cache)
are deliberately dropped: they are perf-only and do not change the result.

`crack_body.inc` and the filter macros in `hn_filter.h` are copies of the
`bf_core` originals and must be kept in sync with them.

## Build & run

```
make
./hn_poc
```

Uses the repo's vendored OpenCL headers (`../hitag2crack/common/OpenCL-Headers`),
`common/crapto1`'s `filter()` (header-only), and the system ICD loader. It
**prefers a GPU** device and falls back to any device (CPU); the first line of
output names the device and its type. Validated here on pocl's CPU device - the
GPU path is exercised only when a GPU ICD is present. On a box with no
`libOpenCL.so` dev symlink the Makefile falls back to linking `libOpenCL.so.1`
directly.

`poc.c` expands the `#include "crack_body.inc"` in the kernel source itself
before building, so the shared body works on ICDs that do not resolve
`#include` from a program-source string.

On AMD GPUs through Mesa's rusticl, enable the driver explicitly:

```
RUSTICL_ENABLE=radeonsi ./hn_poc
```

Expected output ends with:

```
RESULT: PASS
```

Verified on an AMD Radeon 680M (gfx1035, rusticl / Mesa 25.2) and on pocl's CPU
device; both produce identical survivor masks.

## Benchmark

`./hn_poc bench` times the un-tuned (`hn_crack`) and tuned (`hn_crack_tuned`)
crack kernels on the selected device with OpenCL profiling, over ~4.19M
states/launch. The tuned kernel adds coalesced input, a fully unrolled loop, and
bf_core's f20b subfunction cache.

Single-nonce work (one encrypted nonce, three parity-byte checks per state),
measured here (device profiling time, M states/s):

| Backend                                            | M states/s |
|----------------------------------------------------|------------|
| pocl CPU, un-tuned kernel (Ryzen 7 7735HS)         | ~167       |
| AMD Radeon 680M (rusticl), un-tuned kernel         | ~390       |
| **AMD Radeon 680M (rusticl), tuned kernel**        | **~558**   |
| real AVX2 backend, 1 core (`crack_states_bitsliced_AVX2`) | ~231 |
| real AVX2 backend, all 16 threads                  | ~1220      |

Reading it honestly:
- Tuning (unroll + coalesce + f20b cache) lifted the iGPU ~43% (390 -> 558);
  the f20b cache was almost all of it - unroll + coalesce alone gave only ~4%,
  so this kernel is ALU-bound, not memory- or indexing-bound.
- The tuned iGPU beats a **single** AVX2 core (~2.4x) but is still ~2.2x below
  the **full multicore** AVX2 backend. On this modest iGPU, multicore AVX2 wins.
- The AVX2 figures come from driving proxmark3's real `crack_states_bitsliced_AVX2`
  (256-lane) standalone, single-nonce to match the kernel's per-state work.
- "states/s" counts candidate states fed through the 24-round parity loop; one
  work-item processes 64 bitsliced states.

Not explored: 32-bit lane packing (the kernel uses 64-bit `ulong`, which RDNA2
executes as two 32-bit ops), work-group sizing, the multi-nonce common-bits
reuse, and non-pocl/non-rusticl ICDs.
