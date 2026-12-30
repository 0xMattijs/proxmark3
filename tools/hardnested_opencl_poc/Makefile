# Standalone PoC build. Uses the repo's vendored OpenCL headers and the ICD loader.
# Links -lOpenCL; runs on any ICD (pocl CPU here, a GPU where present).
CC ?= gcc
INC = -I../hitag2crack/common/OpenCL-Headers -I../../common/crapto1
CFLAGS ?= -O2 -Wall -Wextra -std=gnu11
# no dev symlink on this box; link the ICD loader's versioned soname directly if needed
OCLLIB ?= -lOpenCL

hn_poc: poc.c hn_filter.h hn_kernel.cl hn_crack.cl hn_crack_split.cl hn_crack_tuned.cl hn_crack_lane32.cl hn_crack_multinonce.cl crack_body.inc
# crapto1.h is used header-only for filter(); no crapto1.c link needed
	$(CC) $(CFLAGS) $(INC) -o $@ poc.c $(OCLLIB) || \
	$(CC) $(CFLAGS) $(INC) -o $@ poc.c /usr/lib/x86_64-linux-gnu/libOpenCL.so.1

clean:
	rm -f hn_poc
