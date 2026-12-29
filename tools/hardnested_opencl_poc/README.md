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

`./hn_poc bench` times the crack kernel (OpenCL profiling + wall clock) over
~4.19M states/launch x 30 launches. Measured here (device profiling time):

| Device                                   | ms/launch | throughput      |
|------------------------------------------|-----------|-----------------|
| pocl CPU (Ryzen 7 7735HS, 8C/16T)        | ~25.0     | ~167 M states/s |
| AMD Radeon 680M (rusticl, RUSTICL_ENABLE=radeonsi) | ~11.6 | ~362 M states/s |

So the iGPU runs this kernel ~2x the pocl CPU device. Read it as a floor, not a
verdict:
- Both are the **un-tuned** PoC kernel - the `bf_core` reuse optimisations
  (common-bits replay, f20b cache, even-feedback precompute) and early-abort are
  dropped, so neither path is representative of a tuned backend.
- The CPU figure is **pocl's** auto-vectorised kernel, not proxmark3's
  hand-written AVX2/AVX512 `crack_states_bitsliced`, which would likely be
  faster. This is not a GPU-vs-production-CPU-cracker comparison.
- "states/s" counts candidate states fed through the 24-round parity loop; one
  work-item processes 64 bitsliced states.
