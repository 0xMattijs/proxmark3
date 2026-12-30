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

`./hn_poc bench` times the un-tuned (`hn_crack`), tuned (`hn_crack_tuned`) and
32-bit-lane (`hn_crack_lane32`) and multi-nonce (`hn_crack_multinonce`) crack
kernels on the selected device with OpenCL profiling, over ~4.19M states/launch. The tuned kernel adds coalesced input, a
fully unrolled loop, and bf_core's f20b subfunction cache. The lane32 kernel is
the tuned kernel with 32-bit `uint` lanes (32 states/work-item) instead of
64-bit `ulong` (64 states/work-item), launching twice the work-items.

Single-nonce work (one encrypted nonce, three parity-byte checks per state), one
representative run, device profiling time in M states/s (iGPU figures vary
~10% run to run with clocks/thermals):

| Kernel    | Radeon 680M (rusticl) | pocl CPU (Ryzen 7 7735HS) |
|-----------|-----------------------|---------------------------|
| un-tuned  | ~336                  | ~213                      |
| tuned     | ~516                  | ~189                      |
| **lane32**| **~776**              | ~94                       |

Real AVX2 backend (`crack_states_bitsliced_AVX2`, 256-lane, driven standalone,
single-nonce to match the kernel's per-state work): ~231 M states/s on 1 core,
~1220 M states/s across all 16 threads.

Reading it honestly:
- Tuning (unroll + coalesce + f20b cache) lifted the iGPU ~54% (336 -> 516); the
  f20b cache was almost all of it - unroll + coalesce alone gave only ~4%, so
  this kernel is ALU-bound, not memory- or indexing-bound.
- 32-bit lanes are a further ~50% on the iGPU (516 -> 776): RDNA2 executes
  64-bit integer ALU as two 32-bit ops, and halving the per-work-item state
  also halves register/private-memory footprint (A[72] is 288 B vs 576 B).
- The same lane32 change is the *worst* kernel on the CPU (94 vs 213): pocl's
  CPU vectorizer wants wide lanes, and halving them doubles work-item/loop
  overhead with no 64-bit penalty to recover. Lane width must be chosen per
  device type, not globally.
- Best iGPU kernel (lane32, ~776) now beats a single AVX2 core ~3.4x and is
  ~1.6x below the full multicore AVX2 backend - tuning narrowed the gap from
  ~3.6x to ~1.6x but did not flip it. On this 12-CU iGPU, multicore AVX2 still
  wins; a discrete GPU is where the OpenCL path would pay off.
- "states/s" counts candidate states fed through the 24-round parity loop.

### Multi-nonce gauntlet + early-abort

The real crack tests each candidate state against *many* nonces and keeps it
only if it passes every one. `hn_crack_multinonce.cl` models this, with
bf_core's early-abort: once all 32 lanes of a work-item are eliminated, the
remaining nonces are skipped. Survival drops ~1/8 per nonce (three parity
bytes), so most work-items die after 2-3 nonces. At 32 nonces/state, one run:

| Device                | early-abort off | early-abort on | speedup |
|-----------------------|-----------------|----------------|---------|
| Radeon 680M (rusticl) | ~35 M states/s  | ~260 M states/s| ~7.5x   |
| pocl CPU              | ~48 M states/s  | ~175 M states/s| ~3.6x   |

Early-abort is the dominant multi-nonce optimisation and is the structural win
bf_core's common-bits reuse sits on top of. The common-bits reuse itself (skip
recomputing low bits shared between consecutive sorted nonces) is **not**
ported: it needs data-dependent loop bounds that defeat the full unroll the GPU
benefits from, and with early-abort cutting executed nonces to ~2-3 its window
shrinks to a few percent - likely a wash or a loss on this GPU.

### Work-group size

Sweeping the local work-group size on the lane32 kernel (`./hn_poc wg`): the
driver's automatic choice (~727 M/s) is within ~5% of the best explicit size
(256 -> ~764 M/s); only tiny sizes hurt (16 -> ~399, half-empty wavefronts). Not
a meaningful lever here - left to the driver.

Not explored: non-pocl/non-rusticl ICDs (NVIDIA/ROCm/Intel).
