// SPDX-License-Identifier: GPL-2.0
/*
 * Measure what one emulated instruction costs on this machine.
 *   gcc -O2 -o trapbench tests/bench/trapbench.c && ./trapbench
 * Each loop iteration executes one instruction the CPU lacks (so: one #UD
 * trap with the module loaded).  Prints cycles (TSC) per instruction, next
 * to a native SSE2 instruction for scale.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <x86intrin.h>

#define N 200000

#define BENCH(name, insn)                                                    \
	do {                                                                 \
		uint64_t best = ~0ull;                                       \
		for (int rep = 0; rep < 5; rep++) {                          \
			uint64_t t0 = __rdtsc();                             \
			for (int i = 0; i < N; i++)                          \
				__asm__ volatile(insn ::: "xmm0", "xmm1", "eax", "ecx", "cc"); \
			uint64_t t = (__rdtsc() - t0) / N;                   \
			if (t < best)                                        \
				best = t;                                    \
		}                                                            \
		printf("%-34s %6llu cycles\n", name, (unsigned long long)best); \
	} while (0)

int main(void)
{
	__asm__ volatile("pxor %%xmm0, %%xmm0\n\tpcmpeqd %%xmm1, %%xmm1" ::: "xmm0", "xmm1");
	printf("TSC cycles per instruction (best of 5 x %d):\n", N);
	BENCH("paddd (native SSE2, for scale)", "paddd %%xmm1, %%xmm0");
	BENCH("pshufb xmm (SSSE3)", "pshufb %%xmm1, %%xmm0");
	BENCH("pminsd xmm (SSE4.1)", "pminsd %%xmm1, %%xmm0");
	BENCH("roundss xmm (SSE4.1, floorf)", "roundss $1, %%xmm1, %%xmm0");
	BENCH("pcmpistri xmm (SSE4.2)", "pcmpistri $0, %%xmm1, %%xmm0");
	BENCH("crc32 eax (SSE4.2)", "crc32l %%ecx, %%eax");
	BENCH("movbe load (MOVBE)", "movbe (%%rsp), %%eax");
	BENCH("pshufb x2 (one trap if batched)", "pshufb %%xmm1, %%xmm0\n\tpshufb %%xmm1, %%xmm0");
	return 0;
}
