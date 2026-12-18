// SPDX-License-Identifier: GPL-2.0
//! slopinator: software implementation of SSSE3 / SSE4.1 / SSE4.2 (+ POPCNT,
//! MOVBE) for x86-64 CPUs that lack them (e.g. AMD K10 "Athlon II").
//!
//! This crate is `no_std` and contains no kernel bindings.  It is linked into
//! the kernel module (see `../../src/slopinator_main.c`) and, for testing, into
//! a userspace differential fuzzer (`../../tests/fuzz`).
//!
//! Life cycle of one emulated instruction (all three are `extern "C"`):
//!
//! 1. [`slop_prepare`]  decode the instruction bytes, compute the effective
//!    address and read the memory source operand through [`slop_read_mem`].
//!    May fault (page not present) -> the caller retries from sleepable context.
//! 2. [`slop_execute`]  compute the result.  Operates on a 512-byte FXSAVE
//!    image of the task's FPU state and on [`Regs`].  Must be called with the
//!    FPU owned by the kernel (`kernel_fpu_begin()`) because DPPS/DPPD use the
//!    real SSE unit under the user's MXCSR.
//! 3. [`slop_commit`]   write a memory destination (PEXTR*, EXTRACTPS, MOVBE)
//!    through [`slop_write_mem`] and advance RIP.

#![no_std]
#![allow(unexpected_cfgs)]
#![allow(clippy::needless_range_loop)]

mod crc;
mod decode;
mod exec;
mod fp;
mod pcmpstr;
mod vec;

pub use decode::Op;

/// General purpose register file shared with C (`struct slop_regs`).
#[repr(C)]
pub struct Regs {
    /// rax rcx rdx rbx rsp rbp rsi rdi r8..r15 (hardware encoding order).
    pub gpr: [u64; 16],
    pub rip: u64,
    pub rflags: u64,
    pub _rsv0: u64,
    pub _rsv1: u64,
    /// 1 = 64-bit code segment, 0 = 32-bit compatibility mode.
    pub mode64: u32,
    pub _pad: u32,
}

pub const INSN_SIZE: usize = 128;

/// Decoded instruction (`struct slop_insn`, opaque to C except the header).
#[repr(C)]
pub struct Insn {
    /// Faulting user address when a call returns [`SLOP_FAULT`].
    pub fault_addr: u64,
    /// MXCSR exception bits that were raised *and unmasked* ([`SLOP_FPE`]).
    pub fpe_flags: u32,
    /// Instruction length in bytes.
    pub len: u8,
    pub op: Op,
    /// Effective operand size for GPR operands: 2, 4 or 8.
    pub opsize: u8,
    /// Non-zero when the r/m operand is memory.
    pub is_mem: u8,
    pub ea: u64,
    /// ModRM.reg (with REX.R).
    pub reg: u8,
    /// ModRM.rm (with REX.B) for register operands.
    pub rm: u8,
    pub imm: u8,
    /// Size of the memory operand in bytes.
    pub memsz: u8,
    /// Any REX prefix present (changes byte register naming).
    pub rex: u8,
    pub store_len: u8,
    /// Non-zero for the MMX (64-bit, no 66 prefix) form of an SSSE3 op.
    pub mmx: u8,
    /// Non-zero when REX.W (or the equivalent) selects 64-bit operation.
    pub rexw: u8,
    pub mem: [u8; 16],
    pub store: [u8; 8],
    pub _rsv: [u8; 72],
}

const _: () = assert!(core::mem::size_of::<Insn>() == INSN_SIZE);
const _: () = assert!(core::mem::size_of::<Regs>() == 8 * 21);

pub const SLOP_OK: i32 = 0;
/// Not an instruction we emulate: let the kernel deliver SIGILL.
pub const SLOP_UNHANDLED: i32 = 1;
/// A user memory access failed at `fault_addr`.
pub const SLOP_FAULT: i32 = 2;
/// An unmasked SIMD floating-point exception: deliver SIGFPE, RIP unchanged.
pub const SLOP_FPE: i32 = 3;
/// Need more instruction bytes than were supplied.
pub const SLOP_NEED_MORE: i32 = 4;

extern "C" {
    /// Copy `len` bytes of user memory at `addr` into `dst`. 0 on success.
    fn slop_read_mem(cb: *mut core::ffi::c_void, addr: u64, dst: *mut u8, len: usize) -> i32;
    /// Copy `len` bytes from `src` to user memory at `addr`. 0 on success.
    fn slop_write_mem(cb: *mut core::ffi::c_void, addr: u64, src: *const u8, len: usize) -> i32;
    /// Base address of segment `seg` (4 = FS, 5 = GS) of the current task.
    pub(crate) fn slop_seg_base(cb: *mut core::ffi::c_void, seg: u32) -> u64;
}

/// Decode the instruction in `code[0..code_len]` and fetch its memory source.
///
/// # Safety
/// All pointers must be valid; `insn` must point to `INSN_SIZE` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn slop_prepare(
    insn: *mut Insn,
    regs: *const Regs,
    code: *const u8,
    code_len: usize,
    cb: *mut core::ffi::c_void,
) -> i32 {
    let insn = &mut *insn;
    let regs = &*regs;
    let code = core::slice::from_raw_parts(code, code_len);
    let r = decode::decode(insn, regs, code, cb);
    if r != SLOP_OK {
        return r;
    }
    if insn.is_mem != 0 && insn.op.reads_mem() {
        let n = insn.memsz as usize;
        if slop_read_mem(cb, insn.ea, insn.mem.as_mut_ptr(), n) != 0 {
            insn.fault_addr = insn.ea;
            return SLOP_FAULT;
        }
    }
    SLOP_OK
}

/// Does executing this instruction touch FPU/SSE state?
///
/// # Safety
/// `insn` must have been filled by a successful [`slop_prepare`].
#[no_mangle]
pub unsafe extern "C" fn slop_needs_fpu(insn: *const Insn) -> i32 {
    (*insn).op.needs_fpu() as i32
}

/// Execute a prepared instruction.
///
/// # Safety
/// `fx` must point to a 16-byte aligned 512-byte FXSAVE image that is safe to
/// modify; the caller must own the FPU (DPPS/DPPD use real SSE registers).
/// `fx` may be NULL when [`slop_needs_fpu`] returned 0.
/// FPU state an instruction touches, so the caller can work on the live
/// registers instead of a full FXSAVE image:
///   0                 no FPU state (integer instruction)
///   SLOP_FPU_IMAGE    needs a complete FXSAVE image (MMX forms: x87 tag/TOP
///                     state)
///   otherwise         bit n = XMMn is read and/or written; MXCSR may be read
///                     and written.  No other state is accessed, so an image
///                     holding just these registers (and MXCSR) suffices.
///                     With SLOP_FPU_CLOBBER (DPPS/DPPD, which run on the real
///                     SSE unit) execution also overwrites the hardware XMM0,
///                     XMM1 and MXCSR: the caller must write all listed
///                     registers (XMM0/1 included) and MXCSR back afterwards.
pub const SLOP_FPU_IMAGE: u32 = 1 << 31;
pub const SLOP_FPU_CLOBBER: u32 = 1 << 30;

#[no_mangle]
pub unsafe extern "C" fn slop_fpu_usage(insn: *const Insn) -> u32 {
    let insn = &*insn;
    if !insn.op.needs_fpu() {
        return 0;
    }
    if insn.mmx != 0 {
        return SLOP_FPU_IMAGE;
    }
    // xmm0: implicit mask (BLENDV*) / result (PCMPxSTRM); rm may name a GPR,
    // which only costs a harmless extra copy.
    let mut m = 1u32 | (1 << (insn.reg & 15));
    if insn.is_mem == 0 {
        m |= 1 << (insn.rm & 15);
    }
    if matches!(insn.op, Op::Dpps | Op::Dppd) {
        m |= 0b11 | SLOP_FPU_CLOBBER;
    }
    m
}

/// Bytes the instruction stores to memory in slop_commit (0 if none).
#[no_mangle]
pub unsafe extern "C" fn slop_store_len(insn: *const Insn) -> u32 {
    (*insn).store_len as u32
}

#[no_mangle]
pub unsafe extern "C" fn slop_execute(insn: *mut Insn, regs: *mut Regs, fx: *mut u8) -> i32 {
    let insn = &mut *insn;
    let regs = &mut *regs;
    if !insn.op.needs_fpu() {
        return exec::gpr_ops(insn, regs);
    }
    if fx.is_null() {
        return SLOP_UNHANDLED;
    }
    let fx = &mut *(fx as *mut [u8; 512]);
    exec::execute(insn, regs, fx)
}

/// Write the memory destination (if any) and advance RIP.
///
/// # Safety
/// Pointers valid; `insn` executed successfully.
#[no_mangle]
pub unsafe extern "C" fn slop_commit(insn: *mut Insn, regs: *mut Regs, cb: *mut core::ffi::c_void) -> i32 {
    let insn = &mut *insn;
    let regs = &mut *regs;
    if insn.store_len != 0 {
        let n = (insn.store_len as usize).min(8);
        if slop_write_mem(cb, insn.ea, insn.store.as_ptr(), n) != 0 {
            insn.fault_addr = insn.ea;
            return SLOP_FAULT;
        }
    }
    let rip = regs.rip.wrapping_add(insn.len as u64);
    regs.rip = if regs.mode64 != 0 { rip } else { rip & 0xffff_ffff };
    SLOP_OK
}

#[cfg(not(test))]
// With -Cpanic=immediate-abort (kernel build) a panic is an inline `ud2`
// and this handler is never used; Kbuild refuses objects containing `ud2`,
// so no panic is reachable in the module.  Host test builds use it.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    extern "C" {
        fn slop_rust_panic();
    }
    unsafe { slop_rust_panic() }
    loop {}
}
