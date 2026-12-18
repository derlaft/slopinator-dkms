/* SPDX-License-Identifier: GPL-2.0 */
/*
 * C interface of the Rust emulation core (rust/src/lib.rs).
 * Usable from the kernel module and from userspace test programs.
 */
#ifndef SLOPEMU_H
#define SLOPEMU_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stddef.h>
#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
typedef uint8_t u8;
#endif

struct slop_regs {
	u64 gpr[16];	/* rax rcx rdx rbx rsp rbp rsi rdi r8..r15 */
	u64 rip;
	u64 rflags;
	u64 _rsv0;
	u64 _rsv1;
	u32 mode64;
	u32 _pad;
};

#define SLOP_INSN_SIZE 128

struct slop_insn {
	u64 fault_addr;
	u32 fpe_flags;
	u8 len;
	u8 priv[SLOP_INSN_SIZE - 13];
} __attribute__((aligned(8)));

_Static_assert(sizeof(struct slop_insn) == SLOP_INSN_SIZE, "slop_insn size");
_Static_assert(sizeof(struct slop_regs) == 8 * 21, "slop_regs size");

enum {
	SLOP_OK = 0,
	SLOP_UNHANDLED = 1,
	SLOP_FAULT = 2,
	SLOP_FPE = 3,
	SLOP_NEED_MORE = 4,
};

int slop_prepare(struct slop_insn *insn, const struct slop_regs *regs,
		 const u8 *code, size_t code_len, void *cb);
int slop_needs_fpu(const struct slop_insn *insn);
/* 0: no FPU state; SLOP_FPU_IMAGE: needs a full FXSAVE image; else bit n =
 * XMMn used (plus MXCSR): an image with just those is enough. */
#define SLOP_FPU_IMAGE (1u << 31)
/* with the mask: execution clobbers hardware XMM0, XMM1 and MXCSR; write all
 * listed registers and MXCSR back unconditionally */
#define SLOP_FPU_CLOBBER (1u << 30)
#define SLOP_FPU_XMM_MASK 0xffffu
u32 slop_fpu_usage(const struct slop_insn *insn);
/* Bytes slop_commit() will store to memory (0 if none). */
u32 slop_store_len(const struct slop_insn *insn);
int slop_execute(struct slop_insn *insn, struct slop_regs *regs, u8 *fxsave);
int slop_commit(struct slop_insn *insn, struct slop_regs *regs, void *cb);

/* Implemented by the user of the core. Return 0 on success. */
int slop_read_mem(void *cb, u64 addr, void *dst, size_t len);
int slop_write_mem(void *cb, u64 addr, const void *src, size_t len);
/* Base of segment register seg (4 = FS, 5 = GS) of the current task. */
u64 slop_seg_base(void *cb, u32 seg);
void slop_rust_panic(void) __attribute__((noreturn));

#endif
