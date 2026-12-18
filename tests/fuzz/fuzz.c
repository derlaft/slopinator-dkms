// SPDX-License-Identifier: GPL-2.0
/*
 * Differential fuzzer: executes randomly generated SSSE3/SSE4.x/POPCNT/MOVBE
 * instructions on the real CPU (which must support them) and through the
 * slopinator emulator core, then compares every architectural result:
 * GPRs, RFLAGS, XMM/MMX/x87 state, MXCSR and memory.
 *
 * Builds as a 64-bit binary (64-bit mode) and as a 32-bit binary
 * (compatibility mode semantics, 8 XMM registers, no REX).
 *
 *   fuzz [iterations] [seed]                 compare emulator vs this CPU
 *   fuzz iterations seed rec FILE            record hashes of CPU results
 *   fuzz iterations seed play FILE           re-run, compare with FILE
 *
 * rec/play are for validating the kernel module: record on a CPU that has
 * the instructions, replay on one that doesn't (every instruction traps and
 * is emulated by the module).  FUZZ_V=1 for verbose output.
 */
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "../../include/slopemu.h"

#ifdef __x86_64__
#define NGPR 16
#define MODE64 1
#else
#define NGPR 8
#define MODE64 0
#endif

struct state {
	uint64_t gpr[16];
	uint64_t rflags;
	uint64_t pad;
	uint8_t fx[512] __attribute__((aligned(16)));
} __attribute__((aligned(16)));

_Static_assert(__builtin_offsetof(struct state, fx) == 144, "layout");

extern char stub_start[], stub_slot[], stub_end[];

#ifdef __x86_64__
__asm__(".text\n"
	".globl stub_start, stub_slot, stub_end\n"
	"stub_start:\n"
	"push %rbx; push %rbp; push %r12; push %r13; push %r14; push %r15\n"
	"push %rdi; sub $8, %rsp\n"
	"fxrstor64 144(%rdi)\n"
	"pushq 128(%rdi); popfq\n"
	"mov 0(%rdi),%rax; mov 8(%rdi),%rcx; mov 16(%rdi),%rdx; mov 24(%rdi),%rbx\n"
	"mov 40(%rdi),%rbp; mov 48(%rdi),%rsi\n"
	"mov 64(%rdi),%r8; mov 72(%rdi),%r9; mov 80(%rdi),%r10; mov 88(%rdi),%r11\n"
	"mov 96(%rdi),%r12; mov 104(%rdi),%r13; mov 112(%rdi),%r14; mov 120(%rdi),%r15\n"
	"mov 56(%rdi),%rdi\n"
	"stub_slot: .fill 16,1,0x90\n"
	"push %rdi\n"
	"mov 16(%rsp),%rdi\n"
	"popq 56(%rdi)\n"
	"mov %rax,0(%rdi); mov %rcx,8(%rdi); mov %rdx,16(%rdi); mov %rbx,24(%rdi)\n"
	"mov %rbp,40(%rdi); mov %rsi,48(%rdi)\n"
	"mov %r8,64(%rdi); mov %r9,72(%rdi); mov %r10,80(%rdi); mov %r11,88(%rdi)\n"
	"mov %r12,96(%rdi); mov %r13,104(%rdi); mov %r14,112(%rdi); mov %r15,120(%rdi)\n"
	"pushfq; popq 128(%rdi)\n"
	"fxsave64 144(%rdi)\n"
	"add $8, %rsp; pop %rdi\n"
	"pop %r15; pop %r14; pop %r13; pop %r12; pop %rbp; pop %rbx\n"
	"ret\n"
	"stub_end:\n");
#else
__asm__(".text\n"
	".globl stub_start, stub_slot, stub_end\n"
	"stub_start:\n"
	"push %ebx; push %ebp; push %esi; push %edi\n"
	"mov 20(%esp),%edi\n"
	"push %edi\n"
	"fxrstor 144(%edi)\n"
	"pushl 128(%edi); popfl\n"
	"mov 0(%edi),%eax; mov 8(%edi),%ecx; mov 16(%edi),%edx; mov 24(%edi),%ebx\n"
	"mov 40(%edi),%ebp; mov 48(%edi),%esi; mov 56(%edi),%edi\n"
	"stub_slot: .fill 16,1,0x90\n"
	"push %edi\n"
	"mov 4(%esp),%edi\n"
	"popl 56(%edi)\n"
	"mov %eax,0(%edi); mov %ecx,8(%edi); mov %edx,16(%edi); mov %ebx,24(%edi)\n"
	"mov %ebp,40(%edi); mov %esi,48(%edi)\n"
	"pushfl; popl 128(%edi)\n"
	"fxsave 144(%edi)\n"
	"pop %edi\n"
	"pop %edi; pop %esi; pop %ebp; pop %ebx\n"
	"ret\n"
	"stub_end:\n");
#endif

#define CODE_ADDR 0x20000000UL
#define MEM_ADDR 0x10000000UL
#define MEM_SIZE 8192

static uint8_t *code, *slot, *mem;
static void (*run)(struct state *);
static sigjmp_buf jb;

static const char *skip, *tolerate;
static int last_code; static unsigned long last_ip;
static void on_sig(int sig, siginfo_t *si, void *uc)
{
	last_code = si->si_code;
	last_ip = (unsigned long)si->si_addr;
	(void)uc;
	siglongjmp(jb, sig);
}

/* ---- emulator memory callbacks: plain process memory ---- */
int slop_read_mem(void *cb, uint64_t addr, void *dst, size_t len)
{
	(void)cb;
	if (addr < MEM_ADDR || addr + len > MEM_ADDR + MEM_SIZE)
		return -1;
	memcpy(dst, (void *)(uintptr_t)addr, len);
	return 0;
}

int slop_write_mem(void *cb, uint64_t addr, const void *src, size_t len)
{
	(void)cb;
	if (addr < MEM_ADDR || addr + len > MEM_ADDR + MEM_SIZE)
		return -1;
	memcpy((void *)(uintptr_t)addr, src, len);
	return 0;
}

u64 slop_seg_base(void *cb, u32 seg)
{
	(void)cb;
	(void)seg;
	return 0;
}

void slop_rust_panic(void)
{
	fprintf(stderr, "rust panic\n");
	abort();
}

/* ---- RNG ---- */
static uint64_t rs;
static uint64_t rnd(void)
{
	rs ^= rs << 13;
	rs ^= rs >> 7;
	rs ^= rs << 17;
	return rs;
}
static unsigned rn(unsigned n) { return (unsigned)(rnd() % n); }

static const uint32_t f32s[] = {
	0x00000000, 0x80000000, 0x3f800000, 0xbf800000, 0x3f000000, 0xbf000000, 0x3fc00000,
	0xbfc00000, 0x40200000, 0x7f800000, 0xff800000, 0x7fc00000, 0xffc00000, 0x7f800001,
	0xff812345, 0x00000001, 0x80000001, 0x007fffff, 0x00800000, 0x4b000000, 0x4affffff,
	0xcb000001, 0x3effffff, 0x3f000001, 0x7f7fffff, 0xff7fffff, 0x4b7fffff, 0x3f7fffff,
};
static const uint64_t f64s[] = {
	0, 0x8000000000000000ull, 0x3ff0000000000000ull, 0xbff0000000000000ull,
	0x3fe0000000000000ull, 0xbfe0000000000000ull, 0x3ff8000000000000ull,
	0x4004000000000000ull, 0x7ff0000000000000ull, 0xfff0000000000000ull,
	0x7ff8000000000000ull, 0x7ff0000000000001ull, 0xfff4000000000000ull, 1,
	0x800fffffffffffffull, 0x0010000000000000ull, 0x4330000000000000ull,
	0x432fffffffffffffull, 0xc330000000000001ull, 0x3fdfffffffffffffull,
	0x3fe0000000000001ull, 0x7fefffffffffffffull, 0x4337ffffffffffffull,
};

static float randf(void)
{
	union { float f; uint32_t u; } x;
	x.f = (float)((int)rn(2001) - 1000) / (float)(1 + rn(16));
	return x.f;
}

static void fill(uint8_t *p, int n)
{
	int k = rn(8);
	for (int i = 0; i < n;) {
		switch (k) {
		case 0: case 1:
			p[i++] = rnd();
			break;
		case 2: /* small alphabet incl. zero: good for string compares */
			p[i++] = rn(4) == 0 ? 0 : 'a' + rn(3);
			break;
		case 3: { /* words, small alphabet */
			uint16_t w = rn(5) == 0 ? 0 : 0x100 * rn(2) + 'a' + rn(3);
			p[i++] = w;
			if (i < n) p[i++] = w >> 8;
			break;
		}
		case 4: { /* f32 specials */
			uint32_t v = f32s[rn(sizeof(f32s) / 4)];
			if (rn(3) == 0) v ^= rn(16);
			for (int b = 0; b < 4 && i < n; b++) p[i++] = v >> (8 * b);
			break;
		}
		case 5: { /* f64 specials */
			uint64_t v = f64s[rn(sizeof(f64s) / 8)];
			if (rn(3) == 0) v ^= rn(16);
			for (int b = 0; b < 8 && i < n; b++) p[i++] = v >> (8 * b);
			break;
		}
		case 6: { /* normal floats with small integer-ish values */
			float f = randf();
			uint32_t v;
			memcpy(&v, &f, 4);
			for (int b = 0; b < 4 && i < n; b++) p[i++] = v >> (8 * b);
			break;
		}
		default: /* extreme integers */
			p[i++] = (uint8_t[]){0, 0xff, 0x80, 0x7f, 1}[rn(5)];
			break;
		}
	}
}

/* ---- instruction templates ---- */
enum { PN, P66, PF2, PF3 };
#define F_REGGPR 1  /* ModRM.reg names a GPR */
#define F_RMGPR 2   /* ModRM.rm (register form) names a GPR */
#define F_MEMONLY 4
#define F_MMX 8     /* MMX form */

struct tmpl {
	uint8_t map, op, pfx, flags;
	const char *name;
};

static const struct tmpl T[] = {
#define S3(o, n) {0x38, o, P66, 0, n}, {0x38, o, PN, F_MMX, n "(mmx)"}
	S3(0x00, "pshufb"), S3(0x01, "phaddw"), S3(0x02, "phaddd"), S3(0x03, "phaddsw"),
	S3(0x04, "pmaddubsw"), S3(0x05, "phsubw"), S3(0x06, "phsubd"), S3(0x07, "phsubsw"),
	S3(0x08, "psignb"), S3(0x09, "psignw"), S3(0x0a, "psignd"), S3(0x0b, "pmulhrsw"),
	S3(0x1c, "pabsb"), S3(0x1d, "pabsw"), S3(0x1e, "pabsd"),
	{0x3a, 0x0f, P66, 0, "palignr"}, {0x3a, 0x0f, PN, F_MMX, "palignr(mmx)"},
	{0x38, 0x10, P66, 0, "pblendvb"}, {0x38, 0x14, P66, 0, "blendvps"},
	{0x38, 0x15, P66, 0, "blendvpd"}, {0x38, 0x17, P66, 0, "ptest"},
	{0x38, 0x20, P66, 0, "pmovsxbw"}, {0x38, 0x21, P66, 0, "pmovsxbd"},
	{0x38, 0x22, P66, 0, "pmovsxbq"}, {0x38, 0x23, P66, 0, "pmovsxwd"},
	{0x38, 0x24, P66, 0, "pmovsxwq"}, {0x38, 0x25, P66, 0, "pmovsxdq"},
	{0x38, 0x28, P66, 0, "pmuldq"}, {0x38, 0x29, P66, 0, "pcmpeqq"},
	{0x38, 0x2a, P66, F_MEMONLY, "movntdqa"}, {0x38, 0x2b, P66, 0, "packusdw"},
	{0x38, 0x30, P66, 0, "pmovzxbw"}, {0x38, 0x31, P66, 0, "pmovzxbd"},
	{0x38, 0x32, P66, 0, "pmovzxbq"}, {0x38, 0x33, P66, 0, "pmovzxwd"},
	{0x38, 0x34, P66, 0, "pmovzxwq"}, {0x38, 0x35, P66, 0, "pmovzxdq"},
	{0x38, 0x37, P66, 0, "pcmpgtq"},
	{0x38, 0x38, P66, 0, "pminsb"}, {0x38, 0x39, P66, 0, "pminsd"},
	{0x38, 0x3a, P66, 0, "pminuw"}, {0x38, 0x3b, P66, 0, "pminud"},
	{0x38, 0x3c, P66, 0, "pmaxsb"}, {0x38, 0x3d, P66, 0, "pmaxsd"},
	{0x38, 0x3e, P66, 0, "pmaxuw"}, {0x38, 0x3f, P66, 0, "pmaxud"},
	{0x38, 0x40, P66, 0, "pmulld"}, {0x38, 0x41, P66, 0, "phminposuw"},
	{0x3a, 0x08, P66, 0, "roundps"}, {0x3a, 0x09, P66, 0, "roundpd"},
	{0x3a, 0x0a, P66, 0, "roundss"}, {0x3a, 0x0b, P66, 0, "roundsd"},
	{0x3a, 0x0c, P66, 0, "blendps"}, {0x3a, 0x0d, P66, 0, "blendpd"},
	{0x3a, 0x0e, P66, 0, "pblendw"},
	{0x3a, 0x14, P66, F_RMGPR, "pextrb"}, {0x3a, 0x15, P66, F_RMGPR, "pextrw"},
	{0x3a, 0x16, P66, F_RMGPR, "pextrd/q"}, {0x3a, 0x17, P66, F_RMGPR, "extractps"},
	{0x3a, 0x20, P66, F_RMGPR, "pinsrb"}, {0x3a, 0x21, P66, 0, "insertps"},
	{0x3a, 0x22, P66, F_RMGPR, "pinsrd/q"},
	{0x3a, 0x40, P66, 0, "dpps"}, {0x3a, 0x41, P66, 0, "dppd"},
	{0x3a, 0x42, P66, 0, "mpsadbw"},
	{0x3a, 0x60, P66, 0, "pcmpestrm"}, {0x3a, 0x61, P66, 0, "pcmpestri"},
	{0x3a, 0x62, P66, 0, "pcmpistrm"}, {0x3a, 0x63, P66, 0, "pcmpistri"},
	{0x38, 0xf0, PF2, F_REGGPR | F_RMGPR, "crc32b"},
	{0x38, 0xf1, PF2, F_REGGPR | F_RMGPR, "crc32v"},
	{0xb8, 0xb8, PF3, F_REGGPR | F_RMGPR, "popcnt"},
	{0x38, 0xf0, PN, F_REGGPR | F_MEMONLY, "movbe-ld"},
	{0x38, 0xf1, PN, F_REGGPR | F_MEMONLY, "movbe-st"},
};
#define NT (int)(sizeof(T) / sizeof(T[0]))

struct stat_ {
	unsigned ok, mism, ud_both, hw_ud_emu_ok, emu_unh_hw_ok, fpe;
} st[NT];

static int verbose;

static int gpr_ok(int r)
{
	/* never use rsp (4) as a GPR operand / address register */
	return (r & 15) != 4;
}

struct gen {
	uint8_t b[16];
	int len;
	int ti;
	int expect_ud; /* deliberately invalid encoding */
};

/* Builds the instruction and sets up registers so memory operands land in
 * the scratch buffer. Returns 0 if the template can't be used this round. */
static int generate(struct gen *g, struct state *s)
{
	const struct tmpl *t = &T[g->ti = rn(NT)];
	uint8_t *p = g->b;
	int rex = 0;
	g->expect_ud = 0;

	/* optional harmless prefixes */
	if (rn(8) == 0)
		*p++ = (uint8_t[]){0x26, 0x2e, 0x36, 0x3e}[rn(4)];
	int pfx = t->pfx;
	if (rn(64) == 0) { /* wrong mandatory prefix / lock -> expect #UD */
		pfx = rn(4);
		if (rn(4) == 0)
			*p++ = 0xf0;
	}
	if (rn(16) == 0)
		*p++ = 0x66; /* redundant 66 (is an operand-size prefix for GPR ops) */
	switch (pfx) {
	case P66: *p++ = 0x66; break;
	case PF2: *p++ = 0xf2; break;
	case PF3: *p++ = 0xf3; break;
	}
	int a32 = MODE64 && rn(10) == 0;
	if (a32)
		*p++ = 0x67;
#ifdef __x86_64__
	if (rn(3) != 0) {
		rex = 0x40 | rn(16);
		*p++ = rex;
	}
#endif
	*p++ = 0x0f;
	if (t->map != 0xb8)
		*p++ = t->map;
	*p++ = t->op;

	int md = rn(2) ? 3 : rn(3);
	if (t->flags & F_MEMONLY)
		md = rn(3);
	int reg = rn(8), rm = rn(8);
	int R = (rex >> 2) & 1, X = (rex >> 1) & 1, B = rex & 1;
	if ((t->flags & F_REGGPR) && !gpr_ok(reg | R << 3))
		return 0;
	if (md == 3 && (t->flags & F_RMGPR) && !gpr_ok(rm | B << 3))
		return 0;
	*p++ = md << 6 | reg << 3 | rm;
	uint64_t memaddr = MEM_ADDR + 2048 + rn(2048);
	if (rn(8) != 0)
		memaddr &= ~15ull; /* legacy SSE m128 operands must be aligned */
	if (md != 3) {
		if (rm == 4) { /* SIB */
			int base = rn(8), idx = rn(8), sc = rn(4);
			int fb = base | B << 3, fi = idx | X << 3;
			if (!(base == 5 && md == 0) && !gpr_ok(fb))
				return 0;
			if (idx != 4 || X) {
				if (!gpr_ok(fi) || (!(base == 5 && md == 0) && fi == fb))
					return 0;
			}
			*p++ = sc << 6 | idx << 3 | base;
			int64_t disp = md == 1 ? (int8_t)rnd() : (md == 2 ? (int)rn(256) - 128 : 0);
			int64_t ival = 0;
			if (idx != 4 || X) {
				ival = rn(16);
				s->gpr[fi] = ival;
			}
			if (base == 5 && md == 0) {
				disp = (int64_t)memaddr - (ival << sc);
			} else {
				s->gpr[fb] = memaddr - (ival << sc) - disp;
				if (a32 && rn(2))
					s->gpr[fb] |= 0xdead000000000000ull; /* must be ignored */
			}
			if (md == 1) {
				*p++ = (int8_t)disp;
			} else if (md == 2 || (base == 5 && md == 0)) {
				int32_t d = disp;
				memcpy(p, &d, 4);
				p += 4;
			}
		} else if (rm == 5 && md == 0) {
			/* rip-relative (64) / absolute disp32 (32) */
			int32_t d;
			int immlen = t->map == 0x3a;
			uint8_t *next = p + 4 + immlen;
			uint64_t nip = (uint64_t)(uintptr_t)slot + (next - g->b);
			d = MODE64 ? (int32_t)(memaddr - nip) : (int32_t)memaddr;
			memcpy(p, &d, 4);
			p += 4;
		} else {
			int fb = rm | B << 3;
			if (!gpr_ok(fb))
				return 0;
			int64_t disp = md == 1 ? (int8_t)rnd() : (md == 2 ? (int)rn(4096) - 2048 : 0);
			s->gpr[fb] = memaddr - disp;
			if (md == 1)
				*p++ = (int8_t)disp;
			else if (md == 2) {
				int32_t d = disp;
				memcpy(p, &d, 4);
				p += 4;
			}
		}
	}
	if (t->map == 0x3a) {
		uint8_t imm = rnd();
		/* keep dpps/dppd/round imm sensible half of the time */
		*p++ = imm;
	}
	g->len = p - g->b;
	if (g->len > 15)
		return 0;
	return 1;
}

static void dump(const char *tag, struct state *s)
{
	printf("  %s rflags=%08llx mxcsr=%08x\n", tag, (unsigned long long)s->rflags,
	       *(uint32_t *)(s->fx + 24));
	for (int i = 0; i < NGPR; i++)
		printf("   r%-2d=%016llx%s", i, (unsigned long long)s->gpr[i], i % 4 == 3 ? "\n" : "");
	for (int i = 0; i < (MODE64 ? 16 : 8); i++) {
		printf("   xmm%-2d=", i);
		for (int b = 15; b >= 0; b--)
			printf("%02x", s->fx[160 + 16 * i + b]);
		printf("%s", i % 2 ? "\n" : "");
	}
	for (int i = 0; i < 8; i++) {
		printf("   st%d=", i);
		for (int b = 9; b >= 0; b--)
			printf("%02x", s->fx[32 + 16 * i + b]);
		printf("%s", i % 4 == 3 ? "\n" : "");
	}
	printf("   fsw=%04x ftw=%02x\n", *(uint16_t *)(s->fx + 2), s->fx[4]);
}

/*
 * Execute like the kernel's live-register path does: on an image holding
 * only what slop_fpu_usage() declares (the rest is garbage), copying back
 * only that.  A register missing from the mask shows up as a mismatch.
 */
static int exec_sparse(struct slop_insn *in, struct slop_regs *r, uint8_t *fx)
{
	uint32_t u = slop_fpu_usage(in), m = u & SLOP_FPU_XMM_MASK;
	if (u == 0 || (u & SLOP_FPU_IMAGE))
		return slop_execute(in, r, u ? fx : NULL);
	static uint8_t img[512] __attribute__((aligned(16)));
	for (int i = 0; i < 512; i++)
		img[i] = (uint8_t)(rnd() ^ 0x5a);
	memcpy(img + 24, fx + 24, 4);
	for (int i = 0; i < 16; i++)
		if (m & (1u << i))
			memcpy(img + 160 + 16 * i, fx + 160 + 16 * i, 16);
	int rc = slop_execute(in, r, img);
	memcpy(fx + 24, img + 24, 4);
	for (int i = 0; i < 16; i++)
		if (m & (1u << i))
			memcpy(fx + 160 + 16 * i, img + 160 + 16 * i, 16);
	return rc;
}

int main(int argc, char **argv)
{
	long iters = argc > 1 ? atol(argv[1]) : 1000000;
	rs = argc > 2 ? strtoull(argv[2], 0, 0) : 0x1234567;
	verbose = getenv("FUZZ_V") != NULL;
	skip = getenv("FUZZ_SKIP");
	tolerate = getenv("FUZZ_TOLERATE");
	int mode = 0; /* 0 compare, 1 record, 2 replay */
	FILE *rf = NULL;
	if (argc > 4) {
		mode = !strcmp(argv[3], "rec") ? 1 : !strcmp(argv[3], "play") ? 2 : -1;
		if (mode < 0) {
			fprintf(stderr, "bad mode\n");
			return 2;
		}
		rf = fopen(argv[4], mode == 1 ? "wb" : "rb");
		if (!rf) {
			perror(argv[4]);
			return 2;
		}
	}
	long replay_bad = 0, replay_n = 0, replay_sigill = 0, replay_tol = 0;
	if (!rs)
		rs = 1;

	code = mmap((void *)CODE_ADDR, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
		    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	mem = mmap((void *)MEM_ADDR, MEM_SIZE, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	if (code == MAP_FAILED || mem == MAP_FAILED) {
		perror("mmap");
		return 2;
	}
	memcpy(code, stub_start, stub_end - stub_start);
	slot = code + (stub_slot - stub_start);
	run = (void (*)(struct state *))code;

	struct sigaction sa = {.sa_sigaction = on_sig, .sa_flags = SA_SIGINFO};
	sigaction(SIGILL, &sa, 0);
	sigaction(SIGFPE, &sa, 0);
	sigaction(SIGSEGV, &sa, 0);
	sigaction(SIGBUS, &sa, 0);

	static struct state init, hw, em;
	static uint8_t mem_init[MEM_SIZE], mem_hw[MEM_SIZE];
	__asm__ volatile("fxsave %0" : "=m"(init.fx));
	uint32_t mxcsr_mask = *(uint32_t *)(init.fx + 28);
	if (!mxcsr_mask)
		mxcsr_mask = 0xffbf;

	long total_mism = 0, segv = 0;
	for (long it = 0; it < iters; it++) {
		struct gen g;
		/* randomize state */
		for (int i = 0; i < 16; i++)
			init.gpr[i] = rn(4) == 0 ? (uint64_t)((int)rn(41) - 20) : rnd();
#ifndef __x86_64__
		for (int i = 0; i < 16; i++)
			init.gpr[i] &= 0xffffffff;
#endif
		init.gpr[4] = 0;
		init.rflags = 0x202 | (rnd() & 0x8d5);
		fill(init.fx + 160, 256);
		fill(init.fx + 32, 128);
		uint32_t mx = (rnd() & 0x7f) | (rn(8) ? 0x1f80 : (rnd() & 0x1f80)) | (rn(4) << 13);
		if (rn(4) == 0)
			mx |= 0x8000; /* FTZ */
		mx &= mxcsr_mask;
		memcpy(init.fx + 24, &mx, 4);
		uint16_t fsw = (rn(8) << 11) | (rnd() & 0x3f);
		memcpy(init.fx + 2, &fsw, 2);
		init.fx[4] = rnd();
		fill(mem_init, MEM_SIZE);

		if (!generate(&g, &init))
			continue;
		/* FUZZ_SKIP=name,name: skip templates (e.g. popcnt when the CPU
		 * has it natively, so the module never sees it) */
		if (skip && strstr(skip, T[g.ti].name))
			continue;
		memset(slot, 0x90, 16);
		memcpy(slot, g.b, g.len);

		/* ---- emulator ---- */
		memcpy(mem, mem_init, MEM_SIZE);
		em = init;
		int rc = SLOP_OK;
		struct slop_insn in;
		if (mode == 0) {
		struct slop_regs r = {0};
		memcpy(r.gpr, em.gpr, sizeof(r.gpr));
		r.rip = (uint64_t)(uintptr_t)slot;
		r.rflags = em.rflags;
		r.mode64 = MODE64;
		rc = slop_prepare(&in, &r, slot, 16, 0);
		if (rc == SLOP_OK)
			rc = exec_sparse(&in, &r, em.fx);
		if (rc == SLOP_OK)
			rc = slop_commit(&in, &r, 0);
		memcpy(em.gpr, r.gpr, sizeof(r.gpr));
		em.rflags = r.rflags;
		if (rc == SLOP_FAULT) {
			printf("emu fault at %llx (harness addressing bug?) insn:", (unsigned long long)in.fault_addr);
			for (int i = 0; i < g.len; i++) printf(" %02x", g.b[i]);
			printf("\n");
			continue;
		}
		}

		/* ---- hardware ---- */
		memcpy(mem_hw, mem, MEM_SIZE);	/* keep emu memory result */
		memcpy(mem, mem_init, MEM_SIZE);
		hw = init;
		int sig = sigsetjmp(jb, 1);
		if (sig == 0)
			run(&hw);
		/* the stub leaves the random MXCSR loaded: restore a sane one */
		{ unsigned m = 0x1f80; __asm__ volatile("ldmxcsr %0\n\tfninit" :: "m"(m)); }
#ifndef __x86_64__
		for (int i = 0; i < 8; i++)
			hw.gpr[i] &= 0xffffffff;
#endif
		if (mode) {
			/* hash the architecturally visible outcome */
			uint64_t h = 1469598103934665603ull;
#define HB(p, n) for (size_t k_ = 0; k_ < (size_t)(n); k_++) { h ^= ((const uint8_t *)(p))[k_]; h *= 1099511628211ull; }
			if (sig == SIGSEGV || sig == SIGBUS) {
				h = 1; /* skipped */
			} else if (sig) {
				h = 2 + sig;
			} else {
				for (int i = 0; i < NGPR; i++)
					if (i != 4)
						HB(&hw.gpr[i], 8);
				uint64_t fl = hw.rflags & 0x8d5;
				HB(&fl, 8);
				HB(hw.fx + 160, MODE64 ? 256 : 128);
				HB(hw.fx + 24, 4);
				uint16_t top = *(uint16_t *)(hw.fx + 2) & 0x3800;
				HB(&top, 2);
				HB(hw.fx + 4, 1);
				for (int i = 0; i < 8; i++)
					HB(hw.fx + 32 + 16 * i, 10);
				HB(mem, MEM_SIZE);
			}
			if (getenv("FUZZ_DUMP") && atol(getenv("FUZZ_DUMP")) == it) {
				printf("DUMP it=%ld sig=%d hash=%016llx insn:", it, sig, (unsigned long long)h);
				for (int i = 0; i < g.len; i++) printf(" %02x", g.b[i]);
				printf("\n");
				dump("init", &init);
				dump("hw  ", &hw);
			}
			if (mode == 1) {
				fwrite(&h, 8, 1, rf);
			} else {
				uint64_t e;
				if (fread(&e, 8, 1, rf) != 1) {
					fprintf(stderr, "replay file too short\n");
					return 2;
				}
				if (e == 1 || h == 1)
					continue;
				replay_n++;
				if (sig == SIGILL)
					replay_sigill++;
				if (e != h) {
					/* FUZZ_TOLERATE=name,..: report but don't fail (known
					 * QEMU TCG inexactness, see tests/vm/init.sh) */
					if (tolerate && strstr(tolerate, T[g.ti].name))
						replay_tol++;
					else
						replay_bad++;
					st[g.ti].mism++;
					if (replay_bad <= 20) {
						printf("REPLAY MISMATCH it=%ld [%s] sig=%d expected=%s insn:", it, T[g.ti].name, sig,
						       e < 16 ? "signal" : "state");
						for (int i = 0; i < g.len; i++) printf(" %02x", g.b[i]);
						printf("\n");
						if (verbose) {
							dump("init", &init);
							dump("got ", &hw);
						}
					}
				}
			}
			continue;
		}
		struct stat_ *S = &st[g.ti];
		if (sig == SIGSEGV || sig == SIGBUS) {
			segv++;
			if (verbose) {
				printf("hw SIGSEGV:");
				for (int i = 0; i < g.len; i++) printf(" %02x", g.b[i]);
				printf("\n");
			}
			continue;
		}
		if (sig == SIGILL) {
			if (rc == SLOP_UNHANDLED) {
				S->ud_both++;
			} else {
				S->hw_ud_emu_ok++;
				if (S->hw_ud_emu_ok <= 3) {
					printf("[%s] hw #UD but emulator handled:", T[g.ti].name);
					for (int i = 0; i < g.len; i++) printf(" %02x", g.b[i]);
					printf("\n");
				}
			}
			continue;
		}
		if (sig == SIGFPE) {
			if (rc == SLOP_FPE)
				S->fpe++;
			else {
				S->mism++;
				total_mism++;
				printf("[%s] hw SIGFPE code=%d ip=%lx slot=%p, emu rc=%d insn:", T[g.ti].name, last_code, last_ip, slot, rc);
				for (int i = 0; i < g.len; i++) printf(" %02x", g.b[i]);
				printf("\n");
				dump("init", &init);
				dump("emu ", &em);
			}
			continue;
		}
		if (rc == SLOP_UNHANDLED) {
			S->emu_unh_hw_ok++;
			if (S->emu_unh_hw_ok <= 3) {
				printf("[%s] hw executed but emulator declined:", T[g.ti].name);
				for (int i = 0; i < g.len; i++) printf(" %02x", g.b[i]);
				printf("\n");
			}
			continue;
		}
		if (rc == SLOP_FPE) {
			S->mism++;
			total_mism++;
			printf("[%s] emu FPE (flags %x) but hw executed\n", T[g.ti].name, in.fpe_flags);
			continue;
		}
		/* compare */
		const uint64_t fmask = 0x8d5;
		int bad = 0;
		for (int i = 0; i < NGPR; i++)
			if (i != 4 && hw.gpr[i] != em.gpr[i])
				bad |= 1;
		if ((hw.rflags & fmask) != (em.rflags & fmask))
			bad |= 2;
		if (memcmp(hw.fx + 160, em.fx + 160, MODE64 ? 256 : 128))
			bad |= 4;
		if (memcmp(hw.fx + 24, em.fx + 24, 4))
			bad |= 8;
		/* x87/MMX: FSW TOP bits, tag word, register contents */
		if (((*(uint16_t *)(hw.fx + 2)) & 0x3800) != ((*(uint16_t *)(em.fx + 2)) & 0x3800) ||
		    hw.fx[4] != em.fx[4])
			bad |= 16;
		for (int i = 0; i < 8; i++)
			if (memcmp(hw.fx + 32 + 16 * i, em.fx + 32 + 16 * i, 10))
				bad |= 32;
		if (memcmp(mem, mem_hw, MEM_SIZE))
			bad |= 64;
		if (bad) {
			S->mism++;
			total_mism++;
			if (S->mism <= 5) {
				printf("MISMATCH [%s] bits=%x insn:", T[g.ti].name, bad);
				for (int i = 0; i < g.len; i++) printf(" %02x", g.b[i]);
				printf("\n");
				dump("init", &init);
				dump("hw  ", &hw);
				dump("emu ", &em);
			}
		} else {
			S->ok++;
		}
	}

	if (mode == 1) {
		fclose(rf);
		printf("recorded %ld iterations\n", iters);
		return 0;
	}
	if (mode == 2) {
		for (int i = 0; i < NT; i++)
			if (st[i].mism)
				printf("  %-16s %u mismatches\n", T[i].name, st[i].mism);
		printf("replayed %ld instructions (%ld raised SIGILL): %ld mismatches, %ld tolerated\n",
		       replay_n, replay_sigill, replay_bad, replay_tol);
		return replay_bad != 0;
	}
	printf("%-16s %9s %6s %8s %8s %8s %6s\n", "insn", "ok", "mism", "ud-both", "hwUD-emu", "emu-decl", "fpe");
	for (int i = 0; i < NT; i++)
		printf("%-16s %9u %6u %8u %8u %8u %6u\n", T[i].name, st[i].ok, st[i].mism, st[i].ud_both,
		       st[i].hw_ud_emu_ok, st[i].emu_unh_hw_ok, st[i].fpe);
	printf("total mismatches: %ld (hw segv skipped: %ld)\n", total_mism, segv);
	return total_mism != 0;
}
