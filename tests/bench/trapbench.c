// SPDX-License-Identifier: GPL-2.0
/*
 * slopinator-trapbench: measure what one emulated instruction costs.
 *
 *   gcc -O2 -o trapbench trapbench.c && ./trapbench [iterations]
 *
 * Each loop iteration executes one instruction (or two, for the batching
 * test).  On a CPU without SSSE3/SSE4, with the slopinator module loaded,
 * each one is a #UD trap that the module emulates.  Prints TSC cycles per
 * instruction and, from the module's statistics, how many traps it took, so
 * native execution (0 traps) and emulation (1 trap) are told apart.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <x86intrin.h>

#define STATS "/sys/module/slopinator/parameters/stats"
#define PARAM "/sys/module/slopinator/parameters/"

static long iters = 200000;

/* Value of one field of the module's stats, or -1 if not available. */
static long long stat_get(const char *name)
{
	char key[64];
	long long v;
	long long r = -1;
	FILE *f = fopen(STATS, "r");

	if (!f)
		return -1;
	while (fscanf(f, "%63s %lld", key, &v) == 2)
		if (!strcmp(key, name))
			r = v;
	fclose(f);
	return r;
}

static void param_show(const char *name)
{
	char path[256], buf[64] = "?";
	FILE *f;

	snprintf(path, sizeof(path), PARAM "%s", name);
	f = fopen(path, "r");
	if (f) {
		if (fgets(buf, sizeof(buf), f))
			buf[strcspn(buf, "\n")] = 0;
		fclose(f);
	}
	printf(" %s=%s", name, buf);
}

static void header(void)
{
	char line[256];
	FILE *f = fopen("/proc/cpuinfo", "r");

	while (f && fgets(line, sizeof(line), f))
		if (!strncmp(line, "model name", 10)) {
			printf("CPU:   %s", strchr(line, ':') + 2);
			break;
		}
	if (f)
		fclose(f);
	if (stat_get("traps") < 0) {
		printf("module: not loaded (results show native speed or a SIGILL)\n");
	} else {
		printf("module:");
		param_show("max_batch");
		param_show("fake_cpuid");
		printf("\n");
	}
	printf("%ld iterations per test, best of 5; cycles are TSC cycles\n\n", iters);
	printf("%-36s %10s %12s\n", "instruction", "cycles", "traps/iter");
}

#define BENCH(name, n_insn, insn)                                            \
	do {                                                                 \
		uint64_t best = ~0ull;                                       \
		long long t0s = stat_get("traps");                           \
		for (int rep = 0; rep < 5; rep++) {                          \
			uint64_t t0 = __rdtsc();                             \
			for (long i = 0; i < iters; i++)                     \
				__asm__ volatile(insn ::: "xmm0", "xmm1",    \
						 "eax", "ecx", "cc", "memory"); \
			uint64_t t = __rdtsc() - t0;                         \
			if (t < best)                                        \
				best = t;                                    \
		}                                                            \
		long long t1s = stat_get("traps");                           \
		printf("%-36s %10.1f", name, (double)best / iters / (n_insn)); \
		if (t0s >= 0 && t1s >= 0)                                    \
			printf(" %12.2f\n", (double)(t1s - t0s) / (5.0 * iters)); \
		else                                                         \
			printf(" %12s\n", "-");                              \
	} while (0)

int main(int argc, char **argv)
{
	if (argc > 1 && (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help"))) {
		printf("usage: %s [iterations]\n", argv[0]);
		return 0;
	}
	if (argc > 1)
		iters = atol(argv[1]);
	if (iters < 1000)
		iters = 1000;
	setvbuf(stdout, NULL, _IOLBF, 0);
	header();
	__asm__ volatile("pxor %%xmm0, %%xmm0\n\tpcmpeqd %%xmm1, %%xmm1" ::: "xmm0", "xmm1");
	BENCH("paddd (native SSE2, for scale)", 1, "paddd %%xmm1, %%xmm0");
	BENCH("pshufb xmm (SSSE3)", 1, "pshufb %%xmm1, %%xmm0");
	BENCH("pshufb xmm, m128 (SSSE3)", 1, "pshufb -16(%%rsp), %%xmm0");
	BENCH("pminsd xmm (SSE4.1)", 1, "pminsd %%xmm1, %%xmm0");
	BENCH("roundss xmm (SSE4.1, floorf)", 1, "roundss $9, %%xmm1, %%xmm0");
	BENCH("dpps xmm (SSE4.1)", 1, "dpps $0xff, %%xmm1, %%xmm0");
	BENCH("pcmpistri xmm (SSE4.2)", 1, "pcmpistri $0, %%xmm1, %%xmm0");
	BENCH("crc32 r32 (SSE4.2)", 1, "crc32l %%ecx, %%eax");
	BENCH("movbe load (MOVBE)", 1, "movbe -8(%%rsp), %%eax");
	BENCH("2x pshufb back to back (batching)", 2,
	      "pshufb %%xmm1, %%xmm0\n\tpshufb %%xmm1, %%xmm0");
	printf("\ncycles: per instruction.  traps/iter: #UD traps the module handled\n"
	       "per loop iteration: 0 = executed natively, 1 = emulated.  The last\n"
	       "test runs two instructions per iteration: 1 = both handled in one\n"
	       "trap (batching), 2 = one trap each.\n");
	return 0;
}
