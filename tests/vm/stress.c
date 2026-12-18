// SPDX-License-Identifier: GPL-2.0
/*
 * Kernel-module integration tests (run on a CPU *without* SSSE3/SSE4, with
 * slopinator loaded; also runs natively on a CPU that has them, which is how
 * the expected output is produced).
 *
 *   stress chain   threads+signals XMM integrity; prints per-thread results
 *   stress edge    slow path, SIGSEGV, SIGFPE, SIGTRAP, FS/GS, store paths
 */
#define _GNU_SOURCE
#include <asm/prctl.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

static int failures;
#define CHECK(cond, ...)                                                   \
	do {                                                               \
		if (!(cond)) {                                             \
			failures++;                                        \
			printf("FAIL %s:%d: ", __func__, __LINE__);         \
			printf(__VA_ARGS__);                               \
			printf("\n");                                      \
		}                                                          \
	} while (0)

/* ------------------------------------------------------------- chain --- */

/* SIGPROF handler that trashes the XMM registers and MXCSR (the kernel must
 * save/restore the interrupted context, including state we emulated). */
static void prof_handler(int sig)
{
	(void)sig;
	__asm__ volatile("pcmpeqd %%xmm0, %%xmm0\n\t"
			 "pxor %%xmm1, %%xmm1\n\t"
			 "movdqa %%xmm0, %%xmm2\n\t"
			 "movdqa %%xmm0, %%xmm3\n\t"
			 "movdqa %%xmm0, %%xmm8\n\t"
			 "movdqa %%xmm0, %%xmm15\n\t"
			 ::: "xmm0", "xmm1", "xmm2", "xmm3", "xmm8", "xmm15");
	unsigned m = 0x7f80; /* RZ */
	__asm__ volatile("ldmxcsr %0" ::"m"(m));
}

struct chain_arg {
	int id;
	long iters;
	uint64_t out[4];
	int bad_sentinel;
};

static void *chain_thread(void *p)
{
	struct chain_arg *a = p;
	uint32_t seed[4] __attribute__((aligned(16))) = {0x9e3779b9u * (a->id + 1), 0x7f4a7c15u ^ a->id,
							 0x85ebca6bu + a->id, 0xc2b2ae35u};
	static const uint8_t shuf[16] __attribute__((aligned(16))) = {3, 0, 1, 2, 7, 4, 5, 6,
								      11, 8, 9, 10, 15, 12, 13, 14};
	static const uint32_t mul[4] __attribute__((aligned(16))) = {0x01000193, 0x2545f491, 0x9e3779b1, 0x5bd1e995};
	uint64_t crc = a->id, idx_sum = 0;
	uint32_t res[4] __attribute__((aligned(16)));
	uint64_t sent[2] __attribute__((aligned(16)));

	for (long i = 0; i < a->iters; i++) {
		uint64_t idx;
		/* sentinel in xmm9 must survive everything */
		__asm__ volatile(
			"movdqa %[seed], %%xmm0\n\t"
			"movq %[i], %%xmm9\n\t"
			"pshufd $0x44, %%xmm9, %%xmm9\n\t"
			"paddq %%xmm9, %%xmm0\n\t"
			"pshufd $0x1b, %%xmm0, %%xmm1\n\t"
			"pxor %%xmm1, %%xmm0\n\t"
			"pmulld %[mul], %%xmm0\n\t"          /* SSE4.1 */
			"pshufb %[shuf], %%xmm0\n\t"         /* SSSE3 */
			"movdqa %%xmm0, %%xmm1\n\t"
			"psrld $7, %%xmm1\n\t"
			"pxor %%xmm1, %%xmm0\n\t"
			"pmaxud %[mul], %%xmm1\n\t"          /* SSE4.1 */
			"paddd %%xmm1, %%xmm0\n\t"
			"phaddd %%xmm1, %%xmm0\n\t"          /* SSSE3 */
			"pabsd %%xmm0, %%xmm2\n\t"           /* SSSE3 */
			"pshufd $0x39, %%xmm2, %%xmm2\n\t"
			"pxor %%xmm2, %%xmm0\n\t"
			"pmulld %[mul], %%xmm0\n\t"
			"movdqa %%xmm0, %[seed]\n\t"
			"pextrq $1, %%xmm0, %%rax\n\t"       /* SSE4.1 */
			"crc32q %%rax, %[crc]\n\t"           /* SSE4.2 */
			"movdqa %%xmm0, %%xmm3\n\t"
			"pcmpistri $0x08, %%xmm2, %%xmm3\n\t" /* SSE4.2 */
			"mov %%rcx, %[idx]\n\t"
			"movdqa %%xmm9, %[sent]\n\t"
			: [seed] "+m"(seed), [crc] "+r"(crc), [idx] "=r"(idx), [sent] "=m"(sent)
			: [mul] "m"(mul), [shuf] "m"(shuf), [i] "r"(i)
			: "rax", "rcx", "xmm0", "xmm1", "xmm2", "xmm3", "xmm9", "cc");
		idx_sum += idx;
		if (sent[0] != (uint64_t)i || sent[1] != (uint64_t)i)
			a->bad_sentinel++;
		if ((i & 1023) == 0)
			sched_yield();
	}
	memcpy(res, seed, 16);
	a->out[0] = ((uint64_t)res[1] << 32) | res[0];
	a->out[1] = ((uint64_t)res[3] << 32) | res[2];
	a->out[2] = crc;
	a->out[3] = idx_sum;
	return NULL;
}

static int test_chain(int nthreads, long iters)
{
	pthread_t th[64];
	struct chain_arg args[64];
	struct sigaction sa = {.sa_handler = prof_handler, .sa_flags = SA_RESTART};
	sigaction(SIGPROF, &sa, NULL);
	struct itimerval it = {{0, 997}, {0, 997}};
	setitimer(ITIMER_PROF, &it, NULL);

	for (int t = 0; t < nthreads; t++) {
		args[t] = (struct chain_arg){.id = t, .iters = iters};
		pthread_create(&th[t], NULL, chain_thread, &args[t]);
	}
	for (int t = 0; t < nthreads; t++) {
		pthread_join(th[t], NULL);
		printf("chain %d: %016llx %016llx %016llx %llu\n", t, (unsigned long long)args[t].out[0],
		       (unsigned long long)args[t].out[1], (unsigned long long)args[t].out[2],
		       (unsigned long long)args[t].out[3]);
		CHECK(args[t].bad_sentinel == 0, "thread %d: xmm9 sentinel corrupted %d times", t,
		      args[t].bad_sentinel);
	}
	struct itimerval off = {0};
	setitimer(ITIMER_PROF, &off, NULL);
	return failures;
}

/* -------------------------------------------------------------- edge --- */

static sigjmp_buf jb;
static volatile siginfo_t last_si;
static volatile uint64_t last_ip;
static volatile unsigned last_mxcsr;

static void catcher(int sig, siginfo_t *si, void *ucv)
{
	ucontext_t *uc = ucv;
	memcpy((void *)&last_si, si, sizeof(*si));
	last_ip = uc->uc_mcontext.gregs[REG_RIP];
	last_mxcsr = uc->uc_mcontext.fpregs->mxcsr;
	siglongjmp(jb, sig);
}

static volatile int traps;
static volatile uint64_t trap_ips[8];
static void trap_handler(int sig, siginfo_t *si, void *ucv)
{
	ucontext_t *uc = ucv;
	(void)sig;
	(void)si;
	if (traps < 8)
		trap_ips[traps] = uc->uc_mcontext.gregs[REG_RIP];
	traps++;
}

extern char tf_insn[], tf_after[], fpe_insn[], segv_insn[];

static void test_slowpath(void)
{
	long ps = sysconf(_SC_PAGESIZE);
	/* fresh anonymous page: not present, nofault read fails -> task_work */
	uint8_t *p = mmap(NULL, 4 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint64_t lo, hi;
	__asm__ volatile("pcmpeqd %%xmm0, %%xmm0\n\t"
			 "pmovzxbw (%2), %%xmm0\n\t"
			 "movq %%xmm0, %0\n\t"
			 "pextrq $1, %%xmm0, %1\n\t"
			 : "=r"(lo), "=r"(hi)
			 : "r"(p)
			 : "xmm0", "memory");
	CHECK(lo == 0 && hi == 0, "pmovzxbw from fresh page: %llx %llx", (unsigned long long)lo,
	      (unsigned long long)hi);

	/* store to a fresh page (copy_to_user_nofault fails first) */
	uint32_t v = 0;
	__asm__ volatile("mov $0x11223344, %%eax\n\t"
			 "movd %%eax, %%xmm1\n\t"
			 "pshufd $0, %%xmm1, %%xmm1\n\t"
			 "pextrd $2, %%xmm1, (%0)\n\t" ::"r"(p + ps + 8)
			 : "eax", "xmm1", "memory");
	memcpy(&v, p + ps + 8, 4);
	CHECK(v == 0x11223344, "pextrd to fresh page: %x", v);

	/* file-backed page not in the page cache */
	char path[] = "/tmp/slopXXXXXX";
	int fd = mkstemp(path);
	uint8_t buf[4096];
	for (int i = 0; i < 4096; i++)
		buf[i] = i * 7;
	if (write(fd, buf, sizeof(buf)) != sizeof(buf))
		perror("write");
	fsync(fd);
	posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
	int dc = open("/proc/sys/vm/drop_caches", O_WRONLY);
	if (dc >= 0) {
		if (write(dc, "3", 1) < 0)
			perror("drop_caches");
		close(dc);
	}
	uint8_t *f = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
	__asm__ volatile("movdqu 16(%2), %%xmm2\n\t"
			 "pblendw $0xf0, 32(%2), %%xmm2\n\t"   /* aligned m128 */
			 "movq %%xmm2, %0\n\t"
			 "pextrq $1, %%xmm2, %1\n\t"
			 : "=r"(lo), "=r"(hi)
			 : "r"(f)
			 : "xmm2", "memory");
	uint64_t elo, ehi;
	memcpy(&elo, buf + 16, 8);
	memcpy(&ehi, buf + 40, 8);
	CHECK(lo == elo && hi == ehi, "pblendw from cold file page: %llx %llx", (unsigned long long)lo,
	      (unsigned long long)hi);
	munmap(f, 4096);
	close(fd);
	unlink(path);
	munmap(p, 4 * ps);
}

static void test_segv(void)
{
	struct sigaction sa = {.sa_sigaction = catcher, .sa_flags = SA_SIGINFO | SA_NODEFER};
	sigaction(SIGSEGV, &sa, NULL);
	long ps = sysconf(_SC_PAGESIZE);
	uint8_t *p = mmap(NULL, ps, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	int sig = sigsetjmp(jb, 1);
	if (!sig) {
		__asm__ volatile(".globl segv_insn\n"
				 "segv_insn: pmovsxwd 8(%0), %%xmm3\n\t" ::"r"(p)
				 : "xmm3");
		CHECK(0, "no signal for PROT_NONE operand");
	} else {
		CHECK(sig == SIGSEGV, "got signal %d", sig);
		CHECK(last_ip == (uint64_t)segv_insn, "SIGSEGV ip %llx != %p", (unsigned long long)last_ip,
		      segv_insn);
		CHECK(last_si.si_addr == p + 8, "si_addr %p != %p", last_si.si_addr, p + 8);
	}
	munmap(p, ps);
	signal(SIGSEGV, SIG_DFL);
}

static void test_fpe(void)
{
	struct sigaction sa = {.sa_sigaction = catcher, .sa_flags = SA_SIGINFO | SA_NODEFER};
	sigaction(SIGFPE, &sa, NULL);
	unsigned m = 0x1f80 & ~0x1000; /* unmask precision */
	volatile int got = 0;
	int sig = sigsetjmp(jb, 1);
	if (!sig) {
		float x = 1.5f;
		__asm__ volatile("ldmxcsr %1\n\t"
				 "movss %0, %%xmm4\n\t"
				 ".globl fpe_insn\n"
				 "fpe_insn: roundss $0, %%xmm4, %%xmm4\n\t" ::"m"(x),
				 "m"(m)
				 : "xmm4");
		got = 1;
	}
	unsigned d = 0x1f80, cur = last_mxcsr;
	__asm__ volatile("ldmxcsr %0" ::"m"(d));
	CHECK(!got && sig == SIGFPE, "expected SIGFPE, sig=%d", sig);
	if (sig == SIGFPE) {
		CHECK(last_si.si_code == FPE_FLTRES, "si_code %d", last_si.si_code);
		CHECK(last_ip == (uint64_t)fpe_insn, "SIGFPE ip %llx != %p", (unsigned long long)last_ip, fpe_insn);
		CHECK(cur & 0x20, "PE flag not set in MXCSR (%x)", cur);
	}
	signal(SIGFPE, SIG_DFL);
}

static void test_trapflag(void)
{
	struct sigaction sa = {.sa_sigaction = trap_handler, .sa_flags = SA_SIGINFO};
	sigaction(SIGTRAP, &sa, NULL);
	traps = 0;
	/* Set TF; the instruction after popf runs with TF set and traps after
	 * it; our emulated pmulld must also report a single-step trap. */
	__asm__ volatile("pushfq\n\t"
			 "orq $0x100, (%%rsp)\n\t"
			 "popfq\n\t"
			 "nop\n\t"
			 ".globl tf_insn\n"
			 "tf_insn: pmulld %%xmm5, %%xmm5\n\t"
			 ".globl tf_after\n"
			 "tf_after: pushfq\n\t"
			 "andq $~0x100, (%%rsp)\n\t"
			 "popfq\n\t" ::
				 : "xmm5", "cc", "memory");
	int found = 0;
	for (int i = 0; i < traps && i < 8; i++)
		if (trap_ips[i] == (uint64_t)tf_after)
			found = 1;
	CHECK(found, "no single-step trap after emulated insn (traps=%d)", traps);
	signal(SIGTRAP, SIG_DFL);
}

static __thread uint8_t tls_buf[32] __attribute__((aligned(16)));

/*
 * Self-modifying code inside one batch: an (emulated, on K10) MOVBE store
 * rewrites the SSE4 instruction right after it.  The CPU would execute the
 * new bytes, so must we (the module caches a window of code bytes).
 */
static void test_smc(void)
{
	static const uint8_t code[] = {
		0x0f, 0x38, 0xf1, 0x05, 0x01, 0x00, 0x00, 0x00, /* movbe %eax, 1(%rip) */
		0x66, 0x0f, 0x38, 0x39, 0xc1,			/* pminsd %xmm1, %xmm0 */
		0xc3,						/* ret */
	};
	uint8_t *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(p != MAP_FAILED, "smc: mmap");
	if (p == MAP_FAILED)
		return;
	for (int round = 0; round < 3; round++) {
		memcpy(p, code, sizeof(code));
		__builtin___clear_cache((char *)p, (char *)p + sizeof(code));
		uint32_t r;
		/* stores 0f 38 3d c1 over "0f 38 39 c1": pminsd -> pmaxsd */
		__asm__ volatile("movd %2, %%xmm0\n\t"
				 "movd %3, %%xmm1\n\t"
				 "sub $128, %%rsp\n\t"
				 "call *%1\n\t"
				 "add $128, %%rsp\n\t"
				 "movd %%xmm0, %0\n\t"
				 : "=r"(r)
				 : "r"(p), "r"(5), "r"(9), "a"(0x0f383dc1)
				 : "xmm0", "xmm1", "memory", "cc");
		CHECK(r == 9, "smc: executed stale code (got %u, want max 9)", r);
		CHECK(p[11] == 0x3d, "smc: store missing");
	}
	munmap(p, 4096);
}

static void test_segments(void)
{
	/* FS: glibc TLS */
	for (int i = 0; i < 32; i++)
		tls_buf[i] = 0x40 + i;
	uint64_t fsbase;
	syscall(SYS_arch_prctl, ARCH_GET_FS, &fsbase);
	long off = (long)((uintptr_t)tls_buf - fsbase);
	uint64_t lo;
	__asm__ volatile("pmovzxbw %%fs:(%1), %%xmm6\n\t"
			 "movq %%xmm6, %0\n\t"
			 : "=r"(lo)
			 : "r"(off)
			 : "xmm6");
	CHECK(lo == 0x0043004200410040ull, "fs: pmovzxbw got %llx", (unsigned long long)lo);

	/* GS: set a GS base (glibc doesn't use GS on x86-64) */
	static uint8_t gsbuf[64] __attribute__((aligned(16)));
	for (int i = 0; i < 64; i++)
		gsbuf[i] = i;
	if (syscall(SYS_arch_prctl, ARCH_SET_GS, gsbuf) == 0) {
		uint32_t d;
		__asm__ volatile("mov $16, %%eax\n\t"
				 "pinsrd $1, %%gs:4(%%rax), %%xmm7\n\t"
				 "pextrd $1, %%xmm7, %0\n\t"
				 : "=r"(d)::"rax", "xmm7");
		CHECK(d == 0x17161514, "gs: pinsrd got %x", d);
	} else {
		printf("note: ARCH_SET_GS failed (%s)\n", strerror(errno));
	}
}

static void test_xmm_preserve(void)
{
	/* emulated instructions must not disturb other XMM regs or MXCSR */
	uint64_t out[16][2] __attribute__((aligned(16)));
	unsigned mx_in = 0x9fc0 | 0x20, mx_out; /* FTZ, DAZ, RZ, PE flag set */
	__asm__ volatile(
		"ldmxcsr %1\n\t"
		"mov $1, %%eax\n\t"
		".irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n\t"
		"movd %%eax, %%xmm\\r\n\t"
		"pshufd $0, %%xmm\\r, %%xmm\\r\n\t"
		"add $0x01010101, %%eax\n\t"
		".endr\n\t"
		"pminud %%xmm3, %%xmm12\n\t"
		"pshufb %%xmm1, %%xmm14\n\t"
		"ptest %%xmm2, %%xmm2\n\t"
		"stmxcsr %2\n\t"
		".irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n\t"
		"movdqa %%xmm\\r, \\r*16(%0)\n\t"
		".endr\n\t" ::"r"(out),
		"m"(mx_in), "m"(mx_out)
		: "eax", "memory", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8",
		  "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "cc");
	unsigned d = 0x1f80;
	__asm__ volatile("ldmxcsr %0" ::"m"(d));
	for (int r = 0; r < 16; r++) {
		uint32_t v = 1 + 0x01010101u * r;
		uint64_t e = ((uint64_t)v << 32) | v;
		if (r == 12) /* pminud(13*, 4*) */
			e = ((uint64_t)(1 + 0x01010101u * 3) << 32) | (1 + 0x01010101u * 3);
		if (r == 14) /* pshufb by 0x02020202 -> byte 2 of 0x0e0e0e0f */
			e = 0x0e0e0e0e0e0e0e0eull;
		CHECK(out[r][0] == e && out[r][1] == e, "xmm%d = %016llx%016llx", r,
		      (unsigned long long)out[r][1], (unsigned long long)out[r][0]);
	}
	CHECK(mx_out == mx_in, "mxcsr changed %x -> %x", mx_in, mx_out);
}

/*
 * uprobe on an emulated instruction: the kernel single-steps a copy of it
 * (out of line, with TF set and a rewritten RIP-relative operand); the
 * module must hand the step back to uprobes instead of raising SIGTRAP.
 * "uprobe-off" prints the file offset to put the probe at.
 */
const uint32_t up_k[4] __attribute__((aligned(16), used)) = {3, 5, 7, 0x10001};
__attribute__((noinline)) static uint64_t up_fn(uint32_t x)
{
	uint64_t r;
	__asm__ volatile("movd %1, %%xmm7\n\t"
			 "pshufd $0, %%xmm7, %%xmm7\n\t"
			 ".globl up_insn\n"
			 "up_insn: pmulld up_k(%%rip), %%xmm7\n\t"
			 "pextrq $1, %%xmm7, %0\n\t"
			 : "=r"(r) : "r"(x) : "xmm7");
	return r;
}
extern char up_insn[];

static void test_uprobe(int print_off, long n)
{
	if (print_off) {
		FILE *f = fopen("/proc/self/maps", "r");
		char line[512];
		unsigned long a, b, off, ip = (unsigned long)up_insn;
		while (fgets(line, sizeof(line), f))
			if (sscanf(line, "%lx-%lx %*s %lx", &a, &b, &off) == 3 && ip >= a && ip < b)
				printf("0x%lx\n", ip - a + off);
		exit(0);
	}
	struct sigaction sa = {.sa_sigaction = trap_handler, .sa_flags = SA_SIGINFO};
	sigaction(SIGTRAP, &sa, NULL);
	traps = 0;
	for (long i = 0; i < n; i++) {
		uint32_t x = (uint32_t)i * 2654435761u;
		uint64_t want = (uint64_t)(uint32_t)(x * 7) | (uint64_t)(uint32_t)(x * 0x10001) << 32;
		uint64_t got = up_fn(x);
		if (got != want) {
			CHECK(0, "uprobe: pmulld wrong %lx != %lx", (unsigned long)got, (unsigned long)want);
			break;
		}
	}
	CHECK(traps == 0, "uprobe: %d stray SIGTRAP(s)", traps);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc > 1 && !strcmp(argv[1], "chain")) {
		int n = argc > 2 ? atoi(argv[2]) : 8;
		long it = argc > 3 ? atol(argv[3]) : 20000;
		test_chain(n, it);
	} else if (argc > 1 && !strcmp(argv[1], "uprobe-off")) {
		test_uprobe(1, 0);
	} else if (argc > 1 && !strcmp(argv[1], "uprobe")) {
		test_uprobe(0, argc > 2 ? atol(argv[2]) : 1000);
	} else {
		test_xmm_preserve();
		test_slowpath();
		test_segv();
		test_fpe();
		test_trapflag();
		test_segments();
		test_smc();
	}
	printf("%s: %d failure(s)\n", argc > 1 ? argv[1] : "edge", failures);
	return failures != 0;
}
