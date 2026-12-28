# hardnested OpenCL PoC

Correctness harness for a GPU/OpenCL backend to the MIFARE Classic *hardnested*
brute force in `client/deps/hardnested/hardnested_bf_core.c`.

## What it validates

The highest-risk part of such a backend is porting the bitsliced Crypto1 filter
network (`f20a/f20b/f20c`) and the LFSR feedback taps to a kernel. This harness:

- extracts those into `hn_filter.h` (kept in sync with `hardnested_bf_core.c`),
- runs the same math 64-lanes-wide in `hn_kernel.cl` (OpenCL `ulong`),
- compares, bit for bit, against a single-bit scalar reference over many random
  48-bit states.

It is **correctness only** - no perf tuning, no key recovery. It is the first
step toward the backend sketched in the design notes: the full
`crack_states_bitsliced` port (even-state transpose, the common-bits reuse,
batched early-abort) builds on a trusted cipher core.

## Build & run

```
make
./hn_poc
```

Uses the repo's vendored OpenCL headers (`../hitag2crack/common/OpenCL-Headers`)
and the system ICD loader. Runs on any OpenCL device; validated here on pocl's
CPU device. On a box with no `libOpenCL.so` dev symlink the Makefile falls back
to linking `libOpenCL.so.1` directly.

Expected output ends with:

```
Keystream + feedback: PASS (0 group-mismatches)
```
