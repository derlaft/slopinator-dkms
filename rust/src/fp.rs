// SPDX-License-Identifier: GPL-2.0
//! Floating-point helpers.
//!
//! ROUNDxx is done with integer bit manipulation (exact, all rounding modes).
//! DPPS/DPPD run on the real SSE unit (present on every x86-64 CPU) with the
//! user's MXCSR loaded, so rounding, DAZ/FTZ and exception flags are exactly
//! what the hardware would produce for the equivalent MULPS/ADDSS sequence.

// MXCSR bits
pub const IE: u32 = 0x01;
pub const PE: u32 = 0x20;
pub const DAZ: u32 = 0x40;
pub const MASKS: u32 = 0x1f80;
pub const FLAGS: u32 = 0x3f;

/// Generic round-to-integral on an IEEE binary format held in a u64.
/// `mbits` = mantissa bits (23 or 52), `ebits` = exponent bits (8 or 11).
/// `mode`: 0 nearest-even, 1 down, 2 up, 3 truncate.
/// Returns (result bits, raised MXCSR flags before precision suppression).
fn round_bits(x: u64, mbits: u32, ebits: u32, mode: u32, daz: bool) -> (u64, u32) {
    let emask = (1u64 << ebits) - 1;
    let bias = (emask >> 1) as i64;
    let sign = x & (1u64 << (mbits + ebits));
    let exp = ((x >> mbits) & emask) as i64;
    let mant = x & ((1u64 << mbits) - 1);
    if exp == emask as i64 {
        if mant != 0 {
            let quiet = 1u64 << (mbits - 1);
            if mant & quiet == 0 {
                return (x | quiet, IE);
            }
        }
        return (x, 0);
    }
    if exp == 0 && mant != 0 && daz {
        return (sign, 0);
    }
    if exp == 0 && mant == 0 {
        return (x, 0);
    }
    let e = exp - bias; // unbiased
    if e >= mbits as i64 {
        return (x, 0); // already integral
    }
    let one = (bias as u64) << mbits; // bits of 1.0
    let neg = sign != 0;
    if e < 0 {
        // 0 < |x| < 1
        let up = match mode {
            0 => e == -1 && mant != 0, // > 0.5 rounds to 1, == 0.5 to 0 (even)
            1 => neg,
            2 => !neg,
            _ => false,
        };
        let r = if up { sign | one } else { sign };
        return (r, PE);
    }
    let fbits = mbits as i64 - e; // number of fractional bits, 1..=mbits
    let fmask = (1u64 << fbits) - 1;
    let frac = x & fmask;
    if frac == 0 {
        return (x, 0);
    }
    let trunc = x & !fmask;
    let half = 1u64 << (fbits - 1);
    let up = match mode {
        0 => frac > half || (frac == half && (x >> fbits) & 1 == 1),
        1 => neg,
        2 => !neg,
        _ => false,
    };
    // Adding one ulp of the integer part to the magnitude; carries into the
    // exponent field are exactly right for IEEE encodings.
    let r = if up { trunc + (1u64 << fbits) } else { trunc };
    (r, PE)
}

fn mode_of(imm: u8, mxcsr: u32) -> u32 {
    if imm & 4 != 0 {
        (mxcsr >> 13) & 3
    } else {
        (imm & 3) as u32
    }
}

/// Returns (result, flags). Precision flag already suppressed per imm[3].
pub fn round32(x: u32, imm: u8, mxcsr: u32) -> (u32, u32) {
    let (r, mut f) = round_bits(x as u64, 23, 8, mode_of(imm, mxcsr), mxcsr & DAZ != 0);
    if imm & 8 != 0 {
        f &= !PE;
    }
    (r as u32, f)
}

pub fn round64(x: u64, imm: u8, mxcsr: u32) -> (u64, u32) {
    let (r, mut f) = round_bits(x, 52, 11, mode_of(imm, mxcsr), mxcsr & DAZ != 0);
    if imm & 8 != 0 {
        f &= !PE;
    }
    (r, f)
}

#[cfg(slop_rethunk)]
macro_rules! ret {
    () => {
        "jmp __x86_return_thunk"
    };
}
#[cfg(not(slop_rethunk))]
macro_rules! ret {
    () => {
        "ret"
    };
}

// extern "C" fn(a: *const [u8;16], b: *const [u8;16], tmp: *mut [u8;48], mxcsr: *mut u32)
// tmp: [0..16] result, [16..32] products, [32..48] first-stage sums (dpps).
// Full-vector result.  Real (Intel) hardware sums in a different operand
// order per output lane, which is visible in NaN propagation:
//   dpps lane0 = (p1+p0)+(p3+p2)  lane1 = (p0+p1)+(p2+p3)
//        lane2 = (p3+p2)+(p1+p0)  lane3 = (p2+p3)+(p0+p1)
//   dppd lane0 = p0+p1            lane1 = p1+p0
// (matches Bochs, verified against hardware by tests/fuzz).
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".pushsection .text.slop_fp,\"ax\",@progbits",
    ".p2align 4",
    ".globl slop_fp_dpps",
    ".type slop_fp_dpps,@function",
    "slop_fp_dpps:",
    "ldmxcsr (%rcx)",
    "movups (%rdi), %xmm0",
    "movups (%rsi), %xmm1",
    "mulps %xmm1, %xmm0",
    "movups %xmm0, 16(%rdx)",
    "movaps %xmm0, %xmm1",
    "shufps $0xb1, %xmm1, %xmm1",
    "addps %xmm0, %xmm1",
    "movups %xmm1, 32(%rdx)",
    "movaps %xmm1, %xmm0",
    "shufpd $1, %xmm0, %xmm0",
    "addps %xmm0, %xmm1",
    "movups %xmm1, (%rdx)",
    "stmxcsr (%rcx)",
    ret!(),
    "int3",
    ".size slop_fp_dpps, .-slop_fp_dpps",
    ".p2align 4",
    ".globl slop_fp_dppd",
    ".type slop_fp_dppd,@function",
    "slop_fp_dppd:",
    "ldmxcsr (%rcx)",
    "movupd (%rdi), %xmm0",
    "movupd (%rsi), %xmm1",
    "mulpd %xmm1, %xmm0",
    "movupd %xmm0, 16(%rdx)",
    "movapd %xmm0, %xmm1",
    "shufpd $1, %xmm1, %xmm1",
    "addpd %xmm1, %xmm0",
    "movupd %xmm0, (%rdx)",
    "stmxcsr (%rcx)",
    ret!(),
    "int3",
    ".size slop_fp_dppd, .-slop_fp_dppd",
    ".popsection",
    options(att_syntax)
);

// 32-bit (cdecl) variant, used only by the 32-bit userspace test build.
#[cfg(target_arch = "x86")]
core::arch::global_asm!(
    ".pushsection .text.slop_fp,\"ax\",@progbits",
    ".globl slop_fp_dpps",
    ".type slop_fp_dpps,@function",
    "slop_fp_dpps:",
    "mov 16(%esp), %ecx",
    "ldmxcsr (%ecx)",
    "mov 4(%esp), %eax",
    "movups (%eax), %xmm0",
    "mov 8(%esp), %eax",
    "movups (%eax), %xmm1",
    "mov 12(%esp), %edx",
    "mulps %xmm1, %xmm0",
    "movups %xmm0, 16(%edx)",
    "movaps %xmm0, %xmm1",
    "shufps $0xb1, %xmm1, %xmm1",
    "addps %xmm0, %xmm1",
    "movups %xmm1, 32(%edx)",
    "movaps %xmm1, %xmm0",
    "shufpd $1, %xmm0, %xmm0",
    "addps %xmm0, %xmm1",
    "movups %xmm1, (%edx)",
    "stmxcsr (%ecx)",
    "ret",
    ".size slop_fp_dpps, .-slop_fp_dpps",
    ".globl slop_fp_dppd",
    ".type slop_fp_dppd,@function",
    "slop_fp_dppd:",
    "mov 16(%esp), %ecx",
    "ldmxcsr (%ecx)",
    "mov 4(%esp), %eax",
    "movupd (%eax), %xmm0",
    "mov 8(%esp), %eax",
    "movupd (%eax), %xmm1",
    "mov 12(%esp), %edx",
    "mulpd %xmm1, %xmm0",
    "movupd %xmm0, 16(%edx)",
    "movapd %xmm0, %xmm1",
    "shufpd $1, %xmm1, %xmm1",
    "addpd %xmm1, %xmm0",
    "movupd %xmm0, (%edx)",
    "stmxcsr (%ecx)",
    "ret",
    ".size slop_fp_dppd, .-slop_fp_dppd",
    ".popsection",
    options(att_syntax)
);

extern "C" {
    fn slop_fp_dpps(a: *const u8, b: *const u8, tmp: *mut u8, mxcsr: *mut u32);
    fn slop_fp_dppd(a: *const u8, b: *const u8, tmp: *mut u8, mxcsr: *mut u32);
}

pub const UE: u32 = 0x10;
const UM: u32 = 0x800;
const FTZ: u32 = 0x8000;

/// MXCSR used for the helper run: all exceptions masked, flags cleared.
/// With underflow unmasked, FTZ has no effect on hardware, and the hardware
/// traps on *any* tiny result (exact ones too), so run without FTZ and
/// detect tiny intermediates ourselves.
fn helper_mxcsr(mxcsr: u32) -> u32 {
    let mut m = (mxcsr | MASKS) & !FLAGS;
    if mxcsr & UM == 0 {
        m &= !FTZ;
    }
    m
}

fn tiny32(b: &[u8]) -> bool {
    b.chunks_exact(4).any(|c| {
        let v = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        v & 0x7f80_0000 == 0 && v & 0x007f_ffff != 0
    })
}

fn tiny64(b: &[u8]) -> bool {
    b.chunks_exact(8).any(|c| {
        let mut q = [0u8; 8];
        q.copy_from_slice(c);
        let v = u64::from_le_bytes(q);
        v & 0x7ff0_0000_0000_0000 == 0 && v & 0x000f_ffff_ffff_ffff != 0
    })
}

/// Returns (per-lane sums, raised flags). Inputs of masked-out lanes must
/// already be zeroed by the caller.
pub fn dpps(a: &[u8; 16], b: &[u8; 16], mxcsr: u32) -> ([u8; 16], u32) {
    let mut tmp = [0u8; 48];
    let mut m = helper_mxcsr(mxcsr);
    unsafe { slop_fp_dpps(a.as_ptr(), b.as_ptr(), tmp.as_mut_ptr(), &mut m) };
    let mut f = m & FLAGS;
    if mxcsr & UM == 0 && tiny32(&tmp) {
        f |= UE;
    }
    let mut r = [0u8; 16];
    r.copy_from_slice(&tmp[..16]);
    (r, f)
}

pub fn dppd(a: &[u8; 16], b: &[u8; 16], mxcsr: u32) -> ([u8; 16], u32) {
    let mut tmp = [0u8; 48];
    let mut m = helper_mxcsr(mxcsr);
    unsafe { slop_fp_dppd(a.as_ptr(), b.as_ptr(), tmp.as_mut_ptr(), &mut m) };
    let mut f = m & FLAGS;
    if mxcsr & UM == 0 && tiny64(&tmp[..32]) {
        f |= UE;
    }
    let mut r = [0u8; 16];
    r.copy_from_slice(&tmp[..16]);
    (r, f)
}
