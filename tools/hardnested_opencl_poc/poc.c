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
// hardnested OpenCL PoC: validate the bitsliced Crypto1 filter + LFSR feedback
// kernel against a scalar reference, across random 48-bit states.
// Correctness harness only - no perf tuning, runs on any OpenCL device (incl. pocl CPU).
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#define CL_TARGET_OPENCL_VERSION 220
#define CL_USE_DEPRECATED_OPENCL_1_2_APIS
#include <CL/cl.h>
#include "hn_filter.h"

#define GROUPS 4096          // work-items; each handles 64 bitsliced states
#define LANES  64

static uint64_t xs = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) { xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17; return xs; }

static char *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    char *b = malloc(n + 1); if (fread(b, 1, n, f) != (size_t)n) { exit(2); }
    b[n] = 0; *len = n; fclose(f); return b;
}

#define CK(x) do { cl_int _e = (x); if (_e != CL_SUCCESS) { \
    fprintf(stderr, "OpenCL error %d at %s:%d (%s)\n", _e, __FILE__, __LINE__, #x); exit(3); } } while (0)

int main(void) {
    // --- scalar reference + bitsliced host input -------------------------
    uint64_t *states = malloc((size_t)GROUPS * LANES * sizeof(uint64_t));
    uint64_t *in     = calloc((size_t)GROUPS * 48, sizeof(uint64_t)); // transposed
    uint64_t *exp_ks = calloc(GROUPS, sizeof(uint64_t));
    uint64_t *exp_fb = calloc(GROUPS, sizeof(uint64_t));

    for (int g = 0; g < GROUPS; g++) {
        for (int L = 0; L < LANES; L++) {
            uint64_t st = rnd() & ((1ull << 48) - 1);   // 48-bit state
            states[(size_t)g * LANES + L] = st;
            // transpose into bitslice: in[g*48 + p] bit L = bit p of st
            for (int p = 0; p < 48; p++)
                if ((st >> p) & 1) in[(size_t)g * 48 + p] |= (1ull << L);
            // scalar reference for this state
            unsigned s[48];
            for (int p = 0; p < 48; p++) s[p] = (st >> p) & 1u;
            unsigned ks = HN_KS(s) & 1u;
            unsigned fb = HN_FB(s) & 1u;
            if (ks) exp_ks[g] |= (1ull << L);
            if (fb) exp_fb[g] |= (1ull << L);
        }
    }

    // --- OpenCL setup ----------------------------------------------------
    cl_platform_id plat; cl_device_id dev;
    CK(clGetPlatformIDs(1, &plat, NULL));
    CK(clGetDeviceIDs(plat, CL_DEVICE_TYPE_ALL, 1, &dev, NULL));
    char pname[256] = {0}, dname[256] = {0};
    clGetPlatformInfo(plat, CL_PLATFORM_NAME, sizeof(pname), pname, NULL);
    clGetDeviceInfo(dev, CL_DEVICE_NAME, sizeof(dname), dname, NULL);
    printf("Platform: %s\nDevice  : %s\n", pname, dname);

    cl_int e;
    cl_context ctx = clCreateContext(NULL, 1, &dev, NULL, NULL, &e); CK(e);
    cl_command_queue q = clCreateCommandQueue(ctx, dev, 0, &e); CK(e);

    size_t klen; char *ksrc = slurp("hn_kernel.cl", &klen);
    cl_program prog = clCreateProgramWithSource(ctx, 1, (const char **)&ksrc, &klen, &e); CK(e);
    if (clBuildProgram(prog, 1, &dev, "", NULL, NULL) != CL_SUCCESS) {
        char log[8192] = {0};
        clGetProgramBuildInfo(prog, dev, CL_PROGRAM_BUILD_LOG, sizeof(log), log, NULL);
        fprintf(stderr, "build log:\n%s\n", log); exit(3);
    }
    cl_kernel k = clCreateKernel(prog, "hn_filter", &e); CK(e);

    size_t in_sz = (size_t)GROUPS * 48 * sizeof(uint64_t);
    size_t out_sz = (size_t)GROUPS * sizeof(uint64_t);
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

    // --- compare ---------------------------------------------------------
    long bad = 0;
    for (int g = 0; g < GROUPS; g++) {
        if (got_ks[g] != exp_ks[g]) { if (bad < 5) printf("KS mismatch grp %d: got %016lx exp %016lx\n", g, got_ks[g], exp_ks[g]); bad++; }
        if (got_fb[g] != exp_fb[g]) { if (bad < 5) printf("FB mismatch grp %d: got %016lx exp %016lx\n", g, got_fb[g], exp_fb[g]); bad++; }
    }
    long total = (long)GROUPS * LANES;
    printf("States checked: %ld  (%d groups x %d lanes)\n", total, GROUPS, LANES);
    printf("Keystream + feedback: %s (%ld group-mismatches)\n", bad ? "FAIL" : "PASS", bad);
    return bad ? 1 : 0;
}
