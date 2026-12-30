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
// hardnested OpenCL PoC. Two correctness harnesses for a prospective GPU/OpenCL
// backend to the MIFARE Classic hardnested brute force, both checking the
// bitsliced kernels against an independent scalar (one-bit-per-state) reference:
//
//   1. hn_filter : the Crypto1 filter (f20a/b/c) and LFSR feedback, one step.
//   2. hn_crack  : the full parity-elimination inner loop of
//                  crack_states_bitsliced, 24 nonce bits with per-byte parity
//                  checks, producing a survivor mask.
//
// Correctness only - no perf tuning, no key recovery. Runs on any OpenCL
// device (validated on pocl's CPU device).
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#define CL_TARGET_OPENCL_VERSION 220
#define CL_USE_DEPRECATED_OPENCL_1_2_APIS
#include <CL/cl.h>
#include "hn_filter.h"
#include "crapto1.h"   // canonical Crypto1 filter(), header-only (static inline)

#define GROUPS 4096          // work-items; each handles 64 bitsliced states
#define LANES  64
#define LANES32 32           // 32-bit-lane variant: states per work-item
#define BENCH_GROUPS (1u << 16)   // 65536 groups x 64 = ~4.19M states / launch
#define BENCH_ITERS  30

static double now_s(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

static uint64_t xs = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) { xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17; return xs; }

static char *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    char *b = malloc(n + 1); if (fread(b, 1, n, f) != (size_t)n) { exit(2); }
    b[n] = 0; *len = n; fclose(f); return b;
}

// Load an OpenCL source file and expand one #include "name" line by splicing in
// that file's contents. Keeps the kernel readable while staying portable to
// ICDs that do not resolve #include from a program-source string.
static char *load_kernel(const char *path) {
    size_t klen; char *src = slurp(path, &klen);
    const char *tag = "#include \"crack_body.inc\"";
    char *at = strstr(src, tag);
    if (!at) return src;
    size_t ilen; char *inc = slurp("crack_body.inc", &ilen);
    char *out = malloc(klen - strlen(tag) + ilen + 1);
    size_t head = (size_t)(at - src);
    memcpy(out, src, head);
    memcpy(out + head, inc, ilen);
    strcpy(out + head + ilen, at + strlen(tag));
    free(src); free(inc);
    return out;
}

#define CK(x) do { cl_int _e = (x); if (_e != CL_SUCCESS) { \
    fprintf(stderr, "OpenCL error %d at %s:%d (%s)\n", _e, __FILE__, __LINE__, #x); exit(3); } } while (0)

static cl_program build(cl_context ctx, cl_device_id dev, const char *src) {
    cl_int e;
    size_t len = strlen(src);
    cl_program prog = clCreateProgramWithSource(ctx, 1, &src, &len, &e); CK(e);
    if (clBuildProgram(prog, 1, &dev, "-I.", NULL, NULL) != CL_SUCCESS) {
        char log[8192] = {0};
        clGetProgramBuildInfo(prog, dev, CL_PROGRAM_BUILD_LOG, sizeof(log), log, NULL);
        fprintf(stderr, "build log:\n%s\n", log); exit(3);
    }
    return prog;
}

// --- scalar reference for the crack loop ------------------------------------
// One 48-bit state, the 24 decrypted-nonce inputs and the parity inputs as
// plain 0/1 unsigned. Shares crack_body.inc with the kernel but runs a single
// bit per state, so a bitslice/transpose/lane bug in the kernel shows up as a
// mismatch. enc_nonce/enc_par are unsigned[] here (one bit each).

// Synthesise enc_par[1..3] so that state a[48] survives (HN_GEN path).
static void gen_par(const unsigned *a, const unsigned *enc_nonce, unsigned *enc_par) {
    unsigned A[72];
    for (int k = 0; k < 48; k++) A[24 + k] = a[k];
    unsigned RES = ~0u; (void)RES;
#define BSV unsigned
#define ZEROS 0u
#define HN_GEN
#include "crack_body.inc"
#undef HN_GEN
#undef ZEROS
#undef BSV
}

// Does state a[48] pass every parity check? (check path)
static unsigned crack_ref(const unsigned *a, const unsigned *enc_nonce, const unsigned *enc_par) {
    unsigned A[72];
    for (int k = 0; k < 48; k++) A[24 + k] = a[k];
    unsigned RES = ~0u;
#define BSV unsigned
#define ZEROS 0u
#include "crack_body.inc"
#undef ZEROS
#undef BSV
    return RES & 1u;
}

// ============================================================================
static int test_filter(cl_context ctx, cl_device_id dev, cl_command_queue q) {
    uint64_t *in     = calloc((size_t)GROUPS * 48, sizeof(uint64_t));
    uint64_t *exp_ks = calloc(GROUPS, sizeof(uint64_t));
    uint64_t *exp_fb = calloc(GROUPS, sizeof(uint64_t));

    for (int g = 0; g < GROUPS; g++) {
        for (int L = 0; L < LANES; L++) {
            uint64_t st = rnd() & ((1ull << 48) - 1);
            for (int p = 0; p < 48; p++)
                if ((st >> p) & 1) in[(size_t)g * 48 + p] |= (1ull << L);
            unsigned s[48];
            for (int p = 0; p < 48; p++) s[p] = (st >> p) & 1u;
            if (HN_KS(s) & 1u) exp_ks[g] |= (1ull << L);
            if (HN_FB(s) & 1u) exp_fb[g] |= (1ull << L);
        }
    }

    cl_int e;
    size_t klen; char *ksrc = slurp("hn_kernel.cl", &klen);
    cl_program prog = build(ctx, dev, ksrc);
    cl_kernel k = clCreateKernel(prog, "hn_filter", &e); CK(e);

    size_t in_sz = (size_t)GROUPS * 48 * sizeof(uint64_t), out_sz = (size_t)GROUPS * sizeof(uint64_t);
    cl_mem b_in = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, in_sz, in, &e); CK(e);
    cl_mem b_ks = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, out_sz, NULL, &e); CK(e);
    cl_mem b_fb = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, out_sz, NULL, &e); CK(e);
    CK(clSetKernelArg(k, 0, sizeof(cl_mem), &b_in));
    CK(clSetKernelArg(k, 1, sizeof(cl_mem), &b_ks));
    CK(clSetKernelArg(k, 2, sizeof(cl_mem), &b_fb));
    size_t gsz = GROUPS;
    CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, NULL, 0, NULL, NULL));
    CK(clFinish(q));

    uint64_t *got_ks = malloc(out_sz), *got_fb = malloc(out_sz);
    CK(clEnqueueReadBuffer(q, b_ks, CL_TRUE, 0, out_sz, got_ks, 0, NULL, NULL));
    CK(clEnqueueReadBuffer(q, b_fb, CL_TRUE, 0, out_sz, got_fb, 0, NULL, NULL));

    long bad = 0;
    for (int g = 0; g < GROUPS; g++) {
        if (got_ks[g] != exp_ks[g]) { if (bad < 5) printf("  KS mismatch grp %d: got %016lx exp %016lx\n", g, got_ks[g], exp_ks[g]); bad++; }
        if (got_fb[g] != exp_fb[g]) { if (bad < 5) printf("  FB mismatch grp %d: got %016lx exp %016lx\n", g, got_fb[g], exp_fb[g]); bad++; }
    }
    printf("[1] filter: %ld states (%d x %d), keystream + feedback: %s (%ld group-mismatches)\n",
           (long)GROUPS * LANES, GROUPS, LANES, bad ? "FAIL" : "PASS", bad);

    clReleaseMemObject(b_in); clReleaseMemObject(b_ks); clReleaseMemObject(b_fb);
    clReleaseKernel(k); clReleaseProgram(prog);
    free(in); free(exp_ks); free(exp_fb); free(got_ks); free(got_fb); free(ksrc);
    return bad != 0;
}

// ============================================================================
static int test_crack(cl_context ctx, cl_device_id dev, cl_command_queue q) {
    // one encrypted nonce + parity set, broadcast to every lane (the real crack
    // tests many candidate states against the same nonces)
    unsigned nonce[24], epar[4] = {0};
    for (int i = 0; i < 24; i++) nonce[i] = rnd() & 1u;

    uint64_t *in = calloc((size_t)GROUPS * 48, sizeof(uint64_t));
    uint64_t *exp = calloc(GROUPS, sizeof(uint64_t));

    // plant a guaranteed survivor at group 0, lane 0
    uint64_t plant = rnd() & ((1ull << 48) - 1);
    unsigned pa[48];
    for (int p = 0; p < 48; p++) pa[p] = (plant >> p) & 1u;
    gen_par(pa, nonce, epar);

    long survivors = 0;
    for (int g = 0; g < GROUPS; g++) {
        for (int L = 0; L < LANES; L++) {
            uint64_t st = (g == 0 && L == 0) ? plant : (rnd() & ((1ull << 48) - 1));
            for (int p = 0; p < 48; p++)
                if ((st >> p) & 1) in[(size_t)g * 48 + p] |= (1ull << L);
            unsigned a[48];
            for (int p = 0; p < 48; p++) a[p] = (st >> p) & 1u;
            if (crack_ref(a, nonce, epar)) { exp[g] |= (1ull << L); survivors++; }
        }
    }

    // broadcast inputs for the kernel: 0 or ~0 per bit
    uint64_t bnonce[24], bpar[4];
    for (int i = 0; i < 24; i++) bnonce[i] = nonce[i] ? ~0ull : 0ull;
    for (int i = 0; i < 4;  i++) bpar[i]   = epar[i]  ? ~0ull : 0ull;

    cl_int e;
    char *ksrc = load_kernel("hn_crack.cl");
    cl_program prog = build(ctx, dev, ksrc);
    cl_kernel k = clCreateKernel(prog, "hn_crack", &e); CK(e);

    size_t in_sz = (size_t)GROUPS * 48 * sizeof(uint64_t), out_sz = (size_t)GROUPS * sizeof(uint64_t);
    cl_mem b_in = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, in_sz, in, &e); CK(e);
    cl_mem b_no = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bnonce), bnonce, &e); CK(e);
    cl_mem b_pa = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bpar), bpar, &e); CK(e);
    cl_mem b_rs = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, out_sz, NULL, &e); CK(e);
    CK(clSetKernelArg(k, 0, sizeof(cl_mem), &b_in));
    CK(clSetKernelArg(k, 1, sizeof(cl_mem), &b_no));
    CK(clSetKernelArg(k, 2, sizeof(cl_mem), &b_pa));
    CK(clSetKernelArg(k, 3, sizeof(cl_mem), &b_rs));
    size_t gsz = GROUPS;
    CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, NULL, 0, NULL, NULL));
    CK(clFinish(q));

    uint64_t *got = malloc(out_sz);
    CK(clEnqueueReadBuffer(q, b_rs, CL_TRUE, 0, out_sz, got, 0, NULL, NULL));

    long bad = 0;
    for (int g = 0; g < GROUPS; g++)
        if (got[g] != exp[g]) { if (bad < 5) printf("  crack mismatch grp %d: got %016lx exp %016lx\n", g, got[g], exp[g]); bad++; }
    int planted_ok = (got[0] & 1ull) && (exp[0] & 1ull);

    printf("[2] crack : %ld states, %ld survivors (scalar ref), planted survivor %s, mask: %s (%ld group-mismatches)\n",
           (long)GROUPS * LANES, survivors, planted_ok ? "kept" : "LOST", (bad || !planted_ok) ? "FAIL" : "PASS", bad);

    clReleaseMemObject(b_in); clReleaseMemObject(b_no); clReleaseMemObject(b_pa); clReleaseMemObject(b_rs);
    clReleaseKernel(k); clReleaseProgram(prog);
    free(in); free(exp); free(got); free(ksrc);
    return bad != 0 || !planted_ok;
}

// Interleave a 24-bit odd state and a 24-bit even state into the 48-bit state
// the same way crack_states_bitsliced does: odd bits at even indices, even bits
// at odd indices. a[p] = bit (p>>1) of (odd state if p even, else even state).
static void interleave(uint32_t odd, uint32_t even, unsigned *a) {
    for (int p = 0; p < 48; p++) a[p] = (((p & 1) ? even : odd) >> (p >> 1)) & 1u;
}

// ============================================================================
// Test 3 - the even/odd split layout a real backend feeds from the state lists:
// one odd state broadcast across lanes, 64 even states transposed into lanes.
static int test_crack_split(cl_context ctx, cl_device_id dev, cl_command_queue q) {
    unsigned nonce[24], epar[4] = {0};
    for (int i = 0; i < 24; i++) nonce[i] = rnd() & 1u;

    uint64_t *even_in = calloc((size_t)GROUPS * 24, sizeof(uint64_t)); // transposed even bits
    uint64_t *exp     = calloc(GROUPS, sizeof(uint64_t));

    // one odd state for the whole launch (bf_core's outer loop iteration)
    uint32_t odd = rnd() & 0xFFFFFF;
    uint32_t plant_even = rnd() & 0xFFFFFF;   // guaranteed survivor at group 0, lane 0

    unsigned pa[48];
    interleave(odd, plant_even, pa);
    gen_par(pa, nonce, epar);

    long survivors = 0;
    for (int g = 0; g < GROUPS; g++) {
        for (int L = 0; L < LANES; L++) {
            uint32_t ev = (g == 0 && L == 0) ? plant_even : (rnd() & 0xFFFFFF);
            for (int k = 0; k < 24; k++)
                if ((ev >> k) & 1) even_in[(size_t)g * 24 + k] |= (1ull << L);
            unsigned a[48];
            interleave(odd, ev, a);
            if (crack_ref(a, nonce, epar)) { exp[g] |= (1ull << L); survivors++; }
        }
    }

    uint64_t bodd[24], bnonce[24], bpar[4];
    for (int k = 0; k < 24; k++) bodd[k]   = ((odd >> k) & 1) ? ~0ull : 0ull;
    for (int i = 0; i < 24; i++) bnonce[i] = nonce[i] ? ~0ull : 0ull;
    for (int i = 0; i < 4;  i++) bpar[i]   = epar[i]  ? ~0ull : 0ull;

    cl_int e;
    char *ksrc = load_kernel("hn_crack_split.cl");
    cl_program prog = build(ctx, dev, ksrc);
    cl_kernel k = clCreateKernel(prog, "hn_crack_split", &e); CK(e);

    size_t ev_sz = (size_t)GROUPS * 24 * sizeof(uint64_t), out_sz = (size_t)GROUPS * sizeof(uint64_t);
    cl_mem b_ev = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, ev_sz, even_in, &e); CK(e);
    cl_mem b_od = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bodd), bodd, &e); CK(e);
    cl_mem b_no = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bnonce), bnonce, &e); CK(e);
    cl_mem b_pa = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bpar), bpar, &e); CK(e);
    cl_mem b_rs = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, out_sz, NULL, &e); CK(e);
    CK(clSetKernelArg(k, 0, sizeof(cl_mem), &b_ev));
    CK(clSetKernelArg(k, 1, sizeof(cl_mem), &b_od));
    CK(clSetKernelArg(k, 2, sizeof(cl_mem), &b_no));
    CK(clSetKernelArg(k, 3, sizeof(cl_mem), &b_pa));
    CK(clSetKernelArg(k, 4, sizeof(cl_mem), &b_rs));
    size_t gsz = GROUPS;
    CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, NULL, 0, NULL, NULL));
    CK(clFinish(q));

    uint64_t *got = malloc(out_sz);
    CK(clEnqueueReadBuffer(q, b_rs, CL_TRUE, 0, out_sz, got, 0, NULL, NULL));

    long bad = 0;
    for (int g = 0; g < GROUPS; g++)
        if (got[g] != exp[g]) { if (bad < 5) printf("  split mismatch grp %d: got %016lx exp %016lx\n", g, got[g], exp[g]); bad++; }
    int planted_ok = (got[0] & 1ull) && (exp[0] & 1ull);

    printf("[3] split : %ld states (even/odd layout), %ld survivors (scalar ref), planted survivor %s, mask: %s (%ld group-mismatches)\n",
           (long)GROUPS * LANES, survivors, planted_ok ? "kept" : "LOST", (bad || !planted_ok) ? "FAIL" : "PASS", bad);

    clReleaseMemObject(b_ev); clReleaseMemObject(b_od); clReleaseMemObject(b_no); clReleaseMemObject(b_pa); clReleaseMemObject(b_rs);
    clReleaseKernel(k); clReleaseProgram(prog);
    free(even_in); free(exp); free(got); free(ksrc);
    return bad != 0 || !planted_ok;
}

// ============================================================================
// Test 4 - ground the bitsliced keystream against crapto1's canonical filter().
// Generates states as (odd, even) halves, runs the hn_filter kernel, and checks
// its keystream output equals crapto1 filter(odd) - tying the GPU result to the
// reference cipher, not just to the macros copied from hardnested_bf_core.c.
static int test_crapto1(cl_context ctx, cl_device_id dev, cl_command_queue q) {
    uint64_t *in     = calloc((size_t)GROUPS * 48, sizeof(uint64_t));
    uint64_t *exp_ks = calloc(GROUPS, sizeof(uint64_t));
    for (int g = 0; g < GROUPS; g++) {
        for (int L = 0; L < LANES; L++) {
            uint32_t odd = rnd() & 0xFFFFFF, even = rnd() & 0xFFFFFF;
            unsigned a[48];
            interleave(odd, even, a);
            for (int p = 0; p < 48; p++) if (a[p]) in[(size_t)g * 48 + p] |= (1ull << L);
            if (filter(odd) & 1) exp_ks[g] |= (1ull << L);   // crapto1 reference
        }
    }

    size_t klen; char *ksrc = slurp("hn_kernel.cl", &klen);
    cl_int e;
    cl_program prog = build(ctx, dev, ksrc);
    cl_kernel k = clCreateKernel(prog, "hn_filter", &e); CK(e);

    size_t in_sz = (size_t)GROUPS * 48 * sizeof(uint64_t), out_sz = (size_t)GROUPS * sizeof(uint64_t);
    cl_mem b_in = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, in_sz, in, &e); CK(e);
    cl_mem b_ks = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, out_sz, NULL, &e); CK(e);
    cl_mem b_fb = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, out_sz, NULL, &e); CK(e);
    CK(clSetKernelArg(k, 0, sizeof(cl_mem), &b_in));
    CK(clSetKernelArg(k, 1, sizeof(cl_mem), &b_ks));
    CK(clSetKernelArg(k, 2, sizeof(cl_mem), &b_fb));
    size_t gsz = GROUPS;
    CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, NULL, 0, NULL, NULL));
    CK(clFinish(q));

    uint64_t *got_ks = malloc(out_sz);
    CK(clEnqueueReadBuffer(q, b_ks, CL_TRUE, 0, out_sz, got_ks, 0, NULL, NULL));

    long bad = 0;
    for (int g = 0; g < GROUPS; g++)
        if (got_ks[g] != exp_ks[g]) { if (bad < 5) printf("  crapto1 mismatch grp %d: got %016lx exp %016lx\n", g, got_ks[g], exp_ks[g]); bad++; }
    printf("[4] crapto1: %ld states, kernel keystream vs crapto1 filter(): %s (%ld group-mismatches)\n",
           (long)GROUPS * LANES, bad ? "FAIL" : "PASS", bad);

    clReleaseMemObject(b_in); clReleaseMemObject(b_ks); clReleaseMemObject(b_fb);
    clReleaseKernel(k); clReleaseProgram(prog);
    free(in); free(exp_ks); free(got_ks); free(ksrc);
    return bad != 0;
}

// ============================================================================
// Tuned crack kernel (hn_crack_tuned): coalesced input + fully unrolled loop.
// Correctness: same survivor mask as the scalar reference.
static int test_crack_tuned(cl_context ctx, cl_device_id dev, cl_command_queue q) {
    unsigned nonce[24], epar[4] = {0};
    for (int i = 0; i < 24; i++) nonce[i] = rnd() & 1u;
    cl_uint ng = GROUPS;
    uint64_t *in  = calloc((size_t)GROUPS * 48, sizeof(uint64_t));   // coalesced: in[p*ng + g]
    uint64_t *exp = calloc(GROUPS, sizeof(uint64_t));
    uint64_t plant = rnd() & ((1ull << 48) - 1);
    unsigned pa[48];
    for (int p = 0; p < 48; p++) pa[p] = (plant >> p) & 1u;
    gen_par(pa, nonce, epar);
    for (int g = 0; g < GROUPS; g++)
        for (int L = 0; L < LANES; L++) {
            uint64_t st = (g == 0 && L == 0) ? plant : (rnd() & ((1ull << 48) - 1));
            for (int p = 0; p < 48; p++) if ((st >> p) & 1) in[(size_t)p * ng + g] |= (1ull << L);
            unsigned a[48];
            for (int p = 0; p < 48; p++) a[p] = (st >> p) & 1u;
            if (crack_ref(a, nonce, epar)) exp[g] |= (1ull << L);
        }
    uint64_t bnonce[24], bpar[4];
    for (int i = 0; i < 24; i++) bnonce[i] = nonce[i] ? ~0ull : 0ull;
    for (int i = 0; i < 4;  i++) bpar[i]   = epar[i]  ? ~0ull : 0ull;

    cl_int e;
    char *ksrc = load_kernel("hn_crack_tuned.cl");
    cl_program prog = build(ctx, dev, ksrc);
    cl_kernel k = clCreateKernel(prog, "hn_crack_tuned", &e); CK(e);
    size_t in_sz = (size_t)GROUPS * 48 * sizeof(uint64_t), out_sz = (size_t)GROUPS * sizeof(uint64_t);
    cl_mem b_in = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, in_sz, in, &e); CK(e);
    cl_mem b_no = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bnonce), bnonce, &e); CK(e);
    cl_mem b_pa = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bpar), bpar, &e); CK(e);
    cl_mem b_rs = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, out_sz, NULL, &e); CK(e);
    CK(clSetKernelArg(k, 0, sizeof(cl_mem), &b_in));
    CK(clSetKernelArg(k, 1, sizeof(cl_uint), &ng));
    CK(clSetKernelArg(k, 2, sizeof(cl_mem), &b_no));
    CK(clSetKernelArg(k, 3, sizeof(cl_mem), &b_pa));
    CK(clSetKernelArg(k, 4, sizeof(cl_mem), &b_rs));
    size_t gsz = GROUPS;
    CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, NULL, 0, NULL, NULL));
    CK(clFinish(q));
    uint64_t *got = malloc(out_sz);
    CK(clEnqueueReadBuffer(q, b_rs, CL_TRUE, 0, out_sz, got, 0, NULL, NULL));
    long bad = 0;
    for (int g = 0; g < GROUPS; g++) if (got[g] != exp[g]) { if (bad < 5) printf("  tuned mismatch grp %d: got %016lx exp %016lx\n", g, got[g], exp[g]); bad++; }
    int planted_ok = (got[0] & 1ull) && (exp[0] & 1ull);
    printf("[5] tuned : %ld states (coalesced+unrolled), planted survivor %s, mask: %s (%ld group-mismatches)\n",
           (long)GROUPS * LANES, planted_ok ? "kept" : "LOST", (bad || !planted_ok) ? "FAIL" : "PASS", bad);
    clReleaseMemObject(b_in); clReleaseMemObject(b_no); clReleaseMemObject(b_pa); clReleaseMemObject(b_rs);
    clReleaseKernel(k); clReleaseProgram(prog);
    free(in); free(exp); free(got); free(ksrc);
    return bad != 0 || !planted_ok;
}

// Benchmark the tuned kernel (coalesced + unrolled).
static int bench_crack_tuned(cl_context ctx, cl_device_id dev) {
    const cl_uint ng = BENCH_GROUPS;
    uint64_t *in = calloc((size_t)ng * 48, sizeof(uint64_t));
    for (size_t i = 0; i < (size_t)ng * 48; i++) in[i] = rnd();
    uint64_t bnonce[24], bpar[4];
    for (int i = 0; i < 24; i++) bnonce[i] = rnd();
    for (int i = 0; i < 4;  i++) bpar[i]   = rnd();
    cl_int e;
    cl_command_queue q = clCreateCommandQueue(ctx, dev, CL_QUEUE_PROFILING_ENABLE, &e); CK(e);
    char *ksrc = load_kernel("hn_crack_tuned.cl");
    cl_program prog = build(ctx, dev, ksrc);
    cl_kernel k = clCreateKernel(prog, "hn_crack_tuned", &e); CK(e);
    size_t in_sz = (size_t)ng * 48 * sizeof(uint64_t), out_sz = (size_t)ng * sizeof(uint64_t);
    cl_mem b_in = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, in_sz, in, &e); CK(e);
    cl_mem b_no = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bnonce), bnonce, &e); CK(e);
    cl_mem b_pa = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bpar), bpar, &e); CK(e);
    cl_mem b_rs = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, out_sz, NULL, &e); CK(e);
    CK(clSetKernelArg(k, 0, sizeof(cl_mem), &b_in));
    CK(clSetKernelArg(k, 1, sizeof(cl_uint), &ng));
    CK(clSetKernelArg(k, 2, sizeof(cl_mem), &b_no));
    CK(clSetKernelArg(k, 3, sizeof(cl_mem), &b_pa));
    CK(clSetKernelArg(k, 4, sizeof(cl_mem), &b_rs));
    size_t gsz = ng;
    CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, NULL, 0, NULL, NULL));
    CK(clFinish(q));
    double wall0 = now_s(); cl_ulong dev_ns = 0;
    for (int it = 0; it < BENCH_ITERS; it++) {
        cl_event ev;
        CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, NULL, 0, NULL, &ev));
        CK(clWaitForEvents(1, &ev));
        cl_ulong t0, t1;
        clGetEventProfilingInfo(ev, CL_PROFILING_COMMAND_START, sizeof(t0), &t0, NULL);
        clGetEventProfilingInfo(ev, CL_PROFILING_COMMAND_END,   sizeof(t1), &t1, NULL);
        dev_ns += (t1 - t0); clReleaseEvent(ev);
    }
    double wall = now_s() - wall0;
    double states = (double)ng * LANES;
    double dps = (dev_ns * 1e-9) / BENCH_ITERS, wps = wall / BENCH_ITERS;
    printf("[bench] TUNED crack kernel, %.2fM states/launch x %d launches\n", states / 1e6, BENCH_ITERS);
    printf("        device: %.3f ms/launch, %.1f M states/s (profiling)\n", dps * 1e3, states / dps / 1e6);
    printf("        wall  : %.3f ms/launch, %.1f M states/s\n", wps * 1e3, states / wps / 1e6);
    clReleaseMemObject(b_in); clReleaseMemObject(b_no); clReleaseMemObject(b_pa); clReleaseMemObject(b_rs);
    clReleaseKernel(k); clReleaseProgram(prog); clReleaseCommandQueue(q);
    free(in); free(ksrc);
    return 0;
}

// ============================================================================
// Benchmark the crack kernel (hn_crack) on the selected device. Correctness
// harness kernel - the bf_core reuse optimisations are dropped - so this is a
// floor, not a tuned backend. Reports device time (OpenCL profiling) and wall
// time over a large state space.
static int bench_crack(cl_context ctx, cl_device_id dev) {
    const size_t NB = BENCH_GROUPS;
    uint64_t *in = calloc(NB * 48, sizeof(uint64_t));
    for (size_t i = 0; i < NB * 48; i++) in[i] = rnd();   // arbitrary work
    uint64_t bnonce[24], bpar[4];
    for (int i = 0; i < 24; i++) bnonce[i] = rnd();
    for (int i = 0; i < 4;  i++) bpar[i]   = rnd();

    cl_int e;
    cl_command_queue q = clCreateCommandQueue(ctx, dev, CL_QUEUE_PROFILING_ENABLE, &e); CK(e);
    char *ksrc = load_kernel("hn_crack.cl");
    cl_program prog = build(ctx, dev, ksrc);
    cl_kernel k = clCreateKernel(prog, "hn_crack", &e); CK(e);

    size_t in_sz = NB * 48 * sizeof(uint64_t), out_sz = NB * sizeof(uint64_t);
    cl_mem b_in = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, in_sz, in, &e); CK(e);
    cl_mem b_no = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bnonce), bnonce, &e); CK(e);
    cl_mem b_pa = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bpar), bpar, &e); CK(e);
    cl_mem b_rs = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, out_sz, NULL, &e); CK(e);
    CK(clSetKernelArg(k, 0, sizeof(cl_mem), &b_in));
    CK(clSetKernelArg(k, 1, sizeof(cl_mem), &b_no));
    CK(clSetKernelArg(k, 2, sizeof(cl_mem), &b_pa));
    CK(clSetKernelArg(k, 3, sizeof(cl_mem), &b_rs));

    size_t gsz = NB;
    // warm-up (also forces the JIT compile to finish)
    CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, NULL, 0, NULL, NULL));
    CK(clFinish(q));

    double wall0 = now_s();
    cl_ulong dev_ns = 0;
    for (int it = 0; it < BENCH_ITERS; it++) {
        cl_event ev;
        CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, NULL, 0, NULL, &ev));
        CK(clWaitForEvents(1, &ev));
        cl_ulong t0, t1;
        clGetEventProfilingInfo(ev, CL_PROFILING_COMMAND_START, sizeof(t0), &t0, NULL);
        clGetEventProfilingInfo(ev, CL_PROFILING_COMMAND_END,   sizeof(t1), &t1, NULL);
        dev_ns += (t1 - t0);
        clReleaseEvent(ev);
    }
    double wall = now_s() - wall0;

    double states = (double)NB * LANES;
    double dev_s_per = (dev_ns * 1e-9) / BENCH_ITERS;
    double wall_s_per = wall / BENCH_ITERS;
    printf("[bench] crack kernel, %.2fM states/launch x %d launches\n", states / 1e6, BENCH_ITERS);
    printf("        device: %.3f ms/launch, %.1f M states/s (profiling)\n",
           dev_s_per * 1e3, states / dev_s_per / 1e6);
    printf("        wall  : %.3f ms/launch, %.1f M states/s (incl. launch overhead)\n",
           wall_s_per * 1e3, states / wall_s_per / 1e6);

    clReleaseMemObject(b_in); clReleaseMemObject(b_no); clReleaseMemObject(b_pa); clReleaseMemObject(b_rs);
    clReleaseKernel(k); clReleaseProgram(prog); clReleaseCommandQueue(q);
    free(in); free(ksrc);
    return 0;
}

// Pick an OpenCL device, preferring a real GPU, then any device, scanning every
// platform. Fills *plat/*dev and returns the CL_DEVICE_TYPE picked.
static cl_device_type pick_device(cl_platform_id *plat, cl_device_id *dev) {
    cl_platform_id plats[16]; cl_uint np = 0;
    clGetPlatformIDs(16, plats, &np);
    const cl_device_type order[] = { CL_DEVICE_TYPE_GPU, CL_DEVICE_TYPE_ALL };
    for (int o = 0; o < 2; o++) {
        for (cl_uint i = 0; i < np; i++) {
            cl_device_id cand;
            if (clGetDeviceIDs(plats[i], order[o], 1, &cand, NULL) == CL_SUCCESS) {
                cl_device_type t = 0;
                clGetDeviceInfo(cand, CL_DEVICE_TYPE, sizeof(t), &t, NULL);
                *plat = plats[i]; *dev = cand; return t;
            }
        }
    }
    fprintf(stderr, "no OpenCL device found\n"); exit(2);
}

// Correctness: 32-bit-lane kernel, same survivor mask as the scalar reference.
static int test_crack_lane32(cl_context ctx, cl_device_id dev, cl_command_queue q) {
    const cl_uint ng = GROUPS * 2;   // half the lanes, twice the work-items -> same states
    unsigned nonce[24], epar[4] = {0};
    for (int i = 0; i < 24; i++) nonce[i] = rnd() & 1u;
    uint32_t *in  = calloc((size_t)ng * 48, sizeof(uint32_t));   // coalesced: in[p*ng + g]
    uint32_t *exp = calloc(ng, sizeof(uint32_t));
    uint64_t plant = rnd() & ((1ull << 48) - 1);
    unsigned pa[48];
    for (int p = 0; p < 48; p++) pa[p] = (plant >> p) & 1u;
    gen_par(pa, nonce, epar);
    for (cl_uint g = 0; g < ng; g++)
        for (int L = 0; L < LANES32; L++) {
            uint64_t st = (g == 0 && L == 0) ? plant : (rnd() & ((1ull << 48) - 1));
            for (int p = 0; p < 48; p++) if ((st >> p) & 1) in[(size_t)p * ng + g] |= (1u << L);
            unsigned a[48];
            for (int p = 0; p < 48; p++) a[p] = (st >> p) & 1u;
            if (crack_ref(a, nonce, epar)) exp[g] |= (1u << L);
        }
    uint32_t bnonce[24], bpar[4];
    for (int i = 0; i < 24; i++) bnonce[i] = nonce[i] ? ~0u : 0u;
    for (int i = 0; i < 4;  i++) bpar[i]   = epar[i]  ? ~0u : 0u;

    cl_int e;
    char *ksrc = load_kernel("hn_crack_lane32.cl");
    cl_program prog = build(ctx, dev, ksrc);
    cl_kernel k = clCreateKernel(prog, "hn_crack_lane32", &e); CK(e);
    size_t in_sz = (size_t)ng * 48 * sizeof(uint32_t), out_sz = (size_t)ng * sizeof(uint32_t);
    cl_mem b_in = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, in_sz, in, &e); CK(e);
    cl_mem b_no = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bnonce), bnonce, &e); CK(e);
    cl_mem b_pa = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bpar), bpar, &e); CK(e);
    cl_mem b_rs = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, out_sz, NULL, &e); CK(e);
    CK(clSetKernelArg(k, 0, sizeof(cl_mem), &b_in));
    CK(clSetKernelArg(k, 1, sizeof(cl_uint), &ng));
    CK(clSetKernelArg(k, 2, sizeof(cl_mem), &b_no));
    CK(clSetKernelArg(k, 3, sizeof(cl_mem), &b_pa));
    CK(clSetKernelArg(k, 4, sizeof(cl_mem), &b_rs));
    size_t gsz = ng;
    CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, NULL, 0, NULL, NULL));
    CK(clFinish(q));
    uint32_t *got = malloc(out_sz);
    CK(clEnqueueReadBuffer(q, b_rs, CL_TRUE, 0, out_sz, got, 0, NULL, NULL));
    long bad = 0;
    for (cl_uint g = 0; g < ng; g++) if (got[g] != exp[g]) { if (bad < 5) printf("  lane32 mismatch grp %u: got %08x exp %08x\n", g, got[g], exp[g]); bad++; }
    int planted_ok = (got[0] & 1u) && (exp[0] & 1u);
    printf("[6] lane32: %ld states (32-bit lanes), planted survivor %s, mask: %s (%ld group-mismatches)\n",
           (long)ng * LANES32, planted_ok ? "kept" : "LOST", (bad || !planted_ok) ? "FAIL" : "PASS", bad);
    clReleaseMemObject(b_in); clReleaseMemObject(b_no); clReleaseMemObject(b_pa); clReleaseMemObject(b_rs);
    clReleaseKernel(k); clReleaseProgram(prog);
    free(in); free(exp); free(got); free(ksrc);
    return bad != 0 || !planted_ok;
}

static int bench_crack_lane32(cl_context ctx, cl_device_id dev) {
    const cl_uint ng = BENCH_GROUPS * 2;   // same state count as the tuned bench
    uint32_t *in = calloc((size_t)ng * 48, sizeof(uint32_t));
    for (size_t i = 0; i < (size_t)ng * 48; i++) in[i] = rnd();
    uint32_t bnonce[24], bpar[4];
    for (int i = 0; i < 24; i++) bnonce[i] = rnd();
    for (int i = 0; i < 4;  i++) bpar[i]   = rnd();
    cl_int e;
    cl_command_queue q = clCreateCommandQueue(ctx, dev, CL_QUEUE_PROFILING_ENABLE, &e); CK(e);
    char *ksrc = load_kernel("hn_crack_lane32.cl");
    cl_program prog = build(ctx, dev, ksrc);
    cl_kernel k = clCreateKernel(prog, "hn_crack_lane32", &e); CK(e);
    size_t in_sz = (size_t)ng * 48 * sizeof(uint32_t), out_sz = (size_t)ng * sizeof(uint32_t);
    cl_mem b_in = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, in_sz, in, &e); CK(e);
    cl_mem b_no = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bnonce), bnonce, &e); CK(e);
    cl_mem b_pa = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bpar), bpar, &e); CK(e);
    cl_mem b_rs = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, out_sz, NULL, &e); CK(e);
    CK(clSetKernelArg(k, 0, sizeof(cl_mem), &b_in));
    CK(clSetKernelArg(k, 1, sizeof(cl_uint), &ng));
    CK(clSetKernelArg(k, 2, sizeof(cl_mem), &b_no));
    CK(clSetKernelArg(k, 3, sizeof(cl_mem), &b_pa));
    CK(clSetKernelArg(k, 4, sizeof(cl_mem), &b_rs));
    size_t gsz = ng;
    CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, NULL, 0, NULL, NULL));
    CK(clFinish(q));
    double wall0 = now_s(); cl_ulong dev_ns = 0;
    for (int it = 0; it < BENCH_ITERS; it++) {
        cl_event ev;
        CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, NULL, 0, NULL, &ev));
        CK(clWaitForEvents(1, &ev));
        cl_ulong t0, t1;
        clGetEventProfilingInfo(ev, CL_PROFILING_COMMAND_START, sizeof(t0), &t0, NULL);
        clGetEventProfilingInfo(ev, CL_PROFILING_COMMAND_END,   sizeof(t1), &t1, NULL);
        dev_ns += (t1 - t0); clReleaseEvent(ev);
    }
    double wall = now_s() - wall0;
    double states = (double)ng * LANES32;
    double dps = (dev_ns * 1e-9) / BENCH_ITERS, wps = wall / BENCH_ITERS;
    printf("[bench] LANE32 crack kernel, %.2fM states/launch x %d launches\n", states / 1e6, BENCH_ITERS);
    printf("        device: %.3f ms/launch, %.1f M states/s (profiling)\n", dps * 1e3, states / dps / 1e6);
    printf("        wall  : %.3f ms/launch, %.1f M states/s\n", wps * 1e3, states / wps / 1e6);
    clReleaseMemObject(b_in); clReleaseMemObject(b_no); clReleaseMemObject(b_pa); clReleaseMemObject(b_rs);
    clReleaseKernel(k); clReleaseProgram(prog); clReleaseCommandQueue(q);
    free(in); free(ksrc);
    return 0;
}

// Work-group size sweep on the lane32 kernel: same work, varying local size.
static int bench_wg_sweep(cl_context ctx, cl_device_id dev) {
    const cl_uint ng = BENCH_GROUPS * 2;
    uint32_t *in = calloc((size_t)ng * 48, sizeof(uint32_t));
    for (size_t i = 0; i < (size_t)ng * 48; i++) in[i] = rnd();
    uint32_t bnonce[24], bpar[4];
    for (int i = 0; i < 24; i++) bnonce[i] = rnd();
    for (int i = 0; i < 4;  i++) bpar[i]   = rnd();
    cl_int e;
    cl_command_queue q = clCreateCommandQueue(ctx, dev, CL_QUEUE_PROFILING_ENABLE, &e); CK(e);
    char *ksrc = load_kernel("hn_crack_lane32.cl");
    cl_program prog = build(ctx, dev, ksrc);
    cl_kernel k = clCreateKernel(prog, "hn_crack_lane32", &e); CK(e);
    size_t kmax = 0;
    clGetKernelWorkGroupInfo(k, dev, CL_KERNEL_WORK_GROUP_SIZE, sizeof(kmax), &kmax, NULL);
    size_t in_sz = (size_t)ng * 48 * sizeof(uint32_t), out_sz = (size_t)ng * sizeof(uint32_t);
    cl_mem b_in = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, in_sz, in, &e); CK(e);
    cl_mem b_no = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bnonce), bnonce, &e); CK(e);
    cl_mem b_pa = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bpar), bpar, &e); CK(e);
    cl_mem b_rs = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, out_sz, NULL, &e); CK(e);
    CK(clSetKernelArg(k, 0, sizeof(cl_mem), &b_in));
    CK(clSetKernelArg(k, 1, sizeof(cl_uint), &ng));
    CK(clSetKernelArg(k, 2, sizeof(cl_mem), &b_no));
    CK(clSetKernelArg(k, 3, sizeof(cl_mem), &b_pa));
    CK(clSetKernelArg(k, 4, sizeof(cl_mem), &b_rs));
    size_t gsz = ng;
    double states = (double)ng * LANES32;
    size_t locals[] = {0, 16, 32, 64, 128, 256};
    printf("[wg] lane32 work-group sweep (kernel max WG = %zu), %.2fM states/launch:\n", kmax, states / 1e6);
    for (unsigned li = 0; li < sizeof(locals)/sizeof(locals[0]); li++) {
        size_t ls = locals[li];
        if (ls != 0 && (ls > kmax || ng % ls != 0)) { printf("        local %4zu : skipped\n", ls); continue; }
        const size_t *lp = ls ? &ls : NULL;
        CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, lp, 0, NULL, NULL));  // warm-up
        CK(clFinish(q));
        cl_ulong dev_ns = 0;
        for (int it = 0; it < BENCH_ITERS; it++) {
            cl_event ev;
            CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, lp, 0, NULL, &ev));
            CK(clWaitForEvents(1, &ev));
            cl_ulong t0, t1;
            clGetEventProfilingInfo(ev, CL_PROFILING_COMMAND_START, sizeof(t0), &t0, NULL);
            clGetEventProfilingInfo(ev, CL_PROFILING_COMMAND_END,   sizeof(t1), &t1, NULL);
            dev_ns += (t1 - t0); clReleaseEvent(ev);
        }
        double dps = (dev_ns * 1e-9) / BENCH_ITERS;
        if (ls == 0) printf("        local auto : %.3f ms, %.1f M states/s\n", dps * 1e3, states / dps / 1e6);
        else         printf("        local %4zu : %.3f ms, %.1f M states/s\n", ls, dps * 1e3, states / dps / 1e6);
    }
    clReleaseMemObject(b_in); clReleaseMemObject(b_no); clReleaseMemObject(b_pa); clReleaseMemObject(b_rs);
    clReleaseKernel(k); clReleaseProgram(prog); clReleaseCommandQueue(q);
    free(in); free(ksrc);
    return 0;
}

#define MN_NONCES 8          // nonces per state for the multi-nonce correctness test

// Correctness: multi-nonce gauntlet - a state survives iff it passes every
// nonce. Also checks early-abort on/off give identical masks.
static int test_crack_multinonce(cl_context ctx, cl_device_id dev, cl_command_queue q) {
    const cl_uint ng = GROUPS * 2;
    unsigned nonce[MN_NONCES][24];
    unsigned epar[MN_NONCES][4];
    for (int t = 0; t < MN_NONCES; t++) {
        for (int i = 0; i < 24; i++) nonce[t][i] = rnd() & 1u;
        for (int i = 0; i < 4;  i++) epar[t][i] = 0;
    }
    uint32_t *in  = calloc((size_t)ng * 48, sizeof(uint32_t));
    uint32_t *exp = calloc(ng, sizeof(uint32_t));
    uint64_t plant = rnd() & ((1ull << 48) - 1);
    unsigned pa[48];
    for (int p = 0; p < 48; p++) pa[p] = (plant >> p) & 1u;
    for (int t = 0; t < MN_NONCES; t++) gen_par(pa, nonce[t], epar[t]);  // planted state passes every nonce
    for (cl_uint gg = 0; gg < ng; gg++)
        for (int L = 0; L < LANES32; L++) {
            uint64_t st = (gg == 0 && L == 0) ? plant : (rnd() & ((1ull << 48) - 1));
            for (int p = 0; p < 48; p++) if ((st >> p) & 1) in[(size_t)p * ng + gg] |= (1u << L);
            unsigned a[48];
            for (int p = 0; p < 48; p++) a[p] = (st >> p) & 1u;
            unsigned pass = 1;
            for (int t = 0; t < MN_NONCES && pass; t++) pass = crack_ref(a, nonce[t], epar[t]);
            if (pass) exp[gg] |= (1u << L);
        }
    uint32_t bnonce[MN_NONCES * 24], bpar[MN_NONCES * 4];
    for (int t = 0; t < MN_NONCES; t++) {
        for (int i = 0; i < 24; i++) bnonce[t * 24 + i] = nonce[t][i] ? ~0u : 0u;
        for (int i = 0; i < 4;  i++) bpar[t * 4 + i]    = epar[t][i]  ? ~0u : 0u;
    }
    cl_int e;
    char *ksrc = load_kernel("hn_crack_multinonce.cl");
    cl_program prog = build(ctx, dev, ksrc);
    cl_kernel k = clCreateKernel(prog, "hn_crack_multinonce", &e); CK(e);
    size_t in_sz = (size_t)ng * 48 * sizeof(uint32_t), out_sz = (size_t)ng * sizeof(uint32_t);
    cl_mem b_in = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, in_sz, in, &e); CK(e);
    cl_mem b_no = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bnonce), bnonce, &e); CK(e);
    cl_mem b_pa = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof(bpar), bpar, &e); CK(e);
    cl_mem b_rs = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, out_sz, NULL, &e); CK(e);
    cl_uint nn = MN_NONCES;
    CK(clSetKernelArg(k, 0, sizeof(cl_mem), &b_in));
    CK(clSetKernelArg(k, 1, sizeof(cl_uint), &ng));
    CK(clSetKernelArg(k, 2, sizeof(cl_uint), &nn));
    CK(clSetKernelArg(k, 4, sizeof(cl_mem), &b_no));
    CK(clSetKernelArg(k, 5, sizeof(cl_mem), &b_pa));
    CK(clSetKernelArg(k, 6, sizeof(cl_mem), &b_rs));
    size_t gsz = ng;
    uint32_t *got0 = malloc(out_sz), *got1 = malloc(out_sz);
    for (int early = 0; early <= 1; early++) {
        cl_uint ea = early;
        CK(clSetKernelArg(k, 3, sizeof(cl_uint), &ea));
        CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, NULL, 0, NULL, NULL));
        CK(clFinish(q));
        CK(clEnqueueReadBuffer(q, b_rs, CL_TRUE, 0, out_sz, early ? got1 : got0, 0, NULL, NULL));
    }
    long bad = 0, ea_diff = 0;
    for (cl_uint gg = 0; gg < ng; gg++) {
        if (got0[gg] != exp[gg]) { if (bad < 5) printf("  mn mismatch grp %u: got %08x exp %08x\n", gg, got0[gg], exp[gg]); bad++; }
        if (got0[gg] != got1[gg]) ea_diff++;
    }
    int planted_ok = (got0[0] & 1u) && (exp[0] & 1u);
    printf("[7] multi : %ld states x %d nonces, planted survivor %s, mask vs ref: %s, early-abort==full: %s (%ld mism, %ld ea-diff)\n",
           (long)ng * LANES32, MN_NONCES, planted_ok ? "kept" : "LOST",
           (bad || !planted_ok) ? "FAIL" : "PASS", ea_diff ? "FAIL" : "PASS", bad, ea_diff);
    clReleaseMemObject(b_in); clReleaseMemObject(b_no); clReleaseMemObject(b_pa); clReleaseMemObject(b_rs);
    clReleaseKernel(k); clReleaseProgram(prog);
    free(in); free(exp); free(got0); free(got1); free(ksrc);
    return bad != 0 || !planted_ok || ea_diff != 0;
}

#define BENCH_NONCES 32      // nonces per state in the multi-nonce bench

static int bench_crack_multinonce(cl_context ctx, cl_device_id dev) {
    const cl_uint ng = BENCH_GROUPS;   // fewer groups: each does BENCH_NONCES passes
    uint32_t *in = calloc((size_t)ng * 48, sizeof(uint32_t));
    for (size_t i = 0; i < (size_t)ng * 48; i++) in[i] = rnd();
    uint32_t *bnonce = malloc(BENCH_NONCES * 24 * sizeof(uint32_t));
    uint32_t *bpar   = malloc(BENCH_NONCES * 4  * sizeof(uint32_t));
    for (size_t i = 0; i < BENCH_NONCES * 24; i++) bnonce[i] = rnd();
    for (size_t i = 0; i < BENCH_NONCES * 4;  i++) bpar[i]   = rnd();
    cl_int e;
    cl_command_queue q = clCreateCommandQueue(ctx, dev, CL_QUEUE_PROFILING_ENABLE, &e); CK(e);
    char *ksrc = load_kernel("hn_crack_multinonce.cl");
    cl_program prog = build(ctx, dev, ksrc);
    cl_kernel k = clCreateKernel(prog, "hn_crack_multinonce", &e); CK(e);
    size_t in_sz = (size_t)ng * 48 * sizeof(uint32_t), out_sz = (size_t)ng * sizeof(uint32_t);
    cl_mem b_in = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, in_sz, in, &e); CK(e);
    cl_mem b_no = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, BENCH_NONCES * 24 * sizeof(uint32_t), bnonce, &e); CK(e);
    cl_mem b_pa = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, BENCH_NONCES * 4 * sizeof(uint32_t), bpar, &e); CK(e);
    cl_mem b_rs = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, out_sz, NULL, &e); CK(e);
    cl_uint nn = BENCH_NONCES;
    CK(clSetKernelArg(k, 0, sizeof(cl_mem), &b_in));
    CK(clSetKernelArg(k, 1, sizeof(cl_uint), &ng));
    CK(clSetKernelArg(k, 2, sizeof(cl_uint), &nn));
    CK(clSetKernelArg(k, 4, sizeof(cl_mem), &b_no));
    CK(clSetKernelArg(k, 5, sizeof(cl_mem), &b_pa));
    CK(clSetKernelArg(k, 6, sizeof(cl_mem), &b_rs));
    size_t gsz = ng;
    double states = (double)ng * LANES32;
    printf("[bench] MULTINONCE kernel, %.2fM states x %d nonces/launch x %d launches\n", states / 1e6, BENCH_NONCES, BENCH_ITERS);
    for (int early = 0; early <= 1; early++) {
        cl_uint ea = early;
        CK(clSetKernelArg(k, 3, sizeof(cl_uint), &ea));
        CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, NULL, 0, NULL, NULL));
        CK(clFinish(q));
        cl_ulong dev_ns = 0;
        for (int it = 0; it < BENCH_ITERS; it++) {
            cl_event ev;
            CK(clEnqueueNDRangeKernel(q, k, 1, NULL, &gsz, NULL, 0, NULL, &ev));
            CK(clWaitForEvents(1, &ev));
            cl_ulong t0, t1;
            clGetEventProfilingInfo(ev, CL_PROFILING_COMMAND_START, sizeof(t0), &t0, NULL);
            clGetEventProfilingInfo(ev, CL_PROFILING_COMMAND_END,   sizeof(t1), &t1, NULL);
            dev_ns += (t1 - t0); clReleaseEvent(ev);
        }
        double dps = (dev_ns * 1e-9) / BENCH_ITERS;
        printf("        early-abort %s: %.3f ms/launch, %.1f M states/s (%.1f M state-nonce/s)\n",
               early ? "ON " : "OFF", dps * 1e3, states / dps / 1e6, states * BENCH_NONCES / dps / 1e6);
    }
    clReleaseMemObject(b_in); clReleaseMemObject(b_no); clReleaseMemObject(b_pa); clReleaseMemObject(b_rs);
    clReleaseKernel(k); clReleaseProgram(prog); clReleaseCommandQueue(q);
    free(in); free(bnonce); free(bpar); free(ksrc);
    return 0;
}

int main(int argc, char **argv) {
    cl_platform_id plat; cl_device_id dev;
    cl_device_type dtype = pick_device(&plat, &dev);
    char pname[256] = {0}, dname[256] = {0};
    clGetPlatformInfo(plat, CL_PLATFORM_NAME, sizeof(pname), pname, NULL);
    clGetDeviceInfo(dev, CL_DEVICE_NAME, sizeof(dname), dname, NULL);
    const char *tn = (dtype & CL_DEVICE_TYPE_GPU) ? "GPU" :
                     (dtype & CL_DEVICE_TYPE_CPU) ? "CPU" :
                     (dtype & CL_DEVICE_TYPE_ACCELERATOR) ? "ACCELERATOR" : "other";
    printf("Platform: %s\nDevice  : %s (%s)\n", pname, dname, tn);

    cl_int e;
    cl_context ctx = clCreateContext(NULL, 1, &dev, NULL, NULL, &e); CK(e);
    cl_command_queue cq = clCreateCommandQueue(ctx, dev, 0, &e); CK(e);

    if (argc > 1 && strcmp(argv[1], "wg") == 0) {
        int brc = bench_wg_sweep(ctx, dev);
        clReleaseCommandQueue(cq); clReleaseContext(ctx);
        return brc;
    }
    if (argc > 1 && strcmp(argv[1], "bench") == 0) {
        int brc = bench_crack(ctx, dev);
        brc |= bench_crack_tuned(ctx, dev);
        brc |= bench_crack_lane32(ctx, dev);
        brc |= bench_crack_multinonce(ctx, dev);
        clReleaseCommandQueue(cq); clReleaseContext(ctx);
        return brc;
    }

    int rc = 0;
    rc |= test_filter(ctx, dev, cq);
    rc |= test_crack(ctx, dev, cq);
    rc |= test_crack_split(ctx, dev, cq);
    rc |= test_crapto1(ctx, dev, cq);
    rc |= test_crack_tuned(ctx, dev, cq);
    rc |= test_crack_lane32(ctx, dev, cq);
    rc |= test_crack_multinonce(ctx, dev, cq);

    clReleaseCommandQueue(cq); clReleaseContext(ctx);
    printf("%s\n", rc ? "RESULT: FAIL" : "RESULT: PASS");
    return rc;
}
