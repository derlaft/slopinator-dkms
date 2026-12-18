// SPDX-License-Identifier: GPL-2.0
//! Instruction semantics.

use crate::crc::crc32c;
use crate::decode::Op;
use crate::fp;
use crate::pcmpstr::pcmpstr;
use crate::vec::{sat_i16, sat_u16, V};
use crate::{Insn, Regs, SLOP_FPE, SLOP_OK, SLOP_UNHANDLED};

const CF: u64 = 1 << 0;
const PF: u64 = 1 << 2;
const AF: u64 = 1 << 4;
const ZF: u64 = 1 << 6;
const SF: u64 = 1 << 7;
const OF: u64 = 1 << 11;
const ARITH: u64 = CF | PF | AF | ZF | SF | OF;

// FXSAVE layout offsets
const FX_FSW: usize = 2;
const FX_FTW: usize = 4;
const FX_MXCSR: usize = 24;
const FX_ST0: usize = 32;
const FX_XMM0: usize = 160;

#[inline]
fn xmm(fx: &[u8; 512], i: u8) -> V {
    let o = FX_XMM0 + 16 * (i as usize & 15);
    let mut v = V::ZERO;
    v.0.copy_from_slice(&fx[o..o + 16]);
    v
}

#[inline]
fn set_xmm(fx: &mut [u8; 512], i: u8, v: &V) {
    let o = FX_XMM0 + 16 * (i as usize & 15);
    fx[o..o + 16].copy_from_slice(&v.0);
}

fn mxcsr(fx: &[u8; 512]) -> u32 {
    u32::from_le_bytes([fx[FX_MXCSR], fx[FX_MXCSR + 1], fx[FX_MXCSR + 2], fx[FX_MXCSR + 3]])
}

fn set_mxcsr(fx: &mut [u8; 512], v: u32) {
    fx[FX_MXCSR..FX_MXCSR + 4].copy_from_slice(&v.to_le_bytes());
}

/// Executing any MMX instruction sets TOP to 0 and tags all registers valid.
/// The FXSAVE image stores ST(i); MMi is physical register i, i.e.
/// ST((i - TOP) & 7).  Rotate the image so ST(i) == Ri afterwards.
fn mmx_enter(fx: &mut [u8; 512]) {
    let fsw = u16::from_le_bytes([fx[FX_FSW], fx[FX_FSW + 1]]);
    let top = ((fsw >> 11) & 7) as usize;
    if top != 0 {
        let mut slots = [[0u8; 16]; 8];
        for s in 0..8 {
            let o = FX_ST0 + 16 * s;
            slots[s].copy_from_slice(&fx[o..o + 16]);
        }
        for r in 0..8 {
            let o = FX_ST0 + 16 * r;
            fx[o..o + 16].copy_from_slice(&slots[(r + 8 - top) & 7]);
        }
        let fsw = fsw & !(7 << 11);
        fx[FX_FSW..FX_FSW + 2].copy_from_slice(&fsw.to_le_bytes());
    }
    fx[FX_FTW] = 0xff;
}

fn mm(fx: &[u8; 512], i: u8) -> u64 {
    let o = FX_ST0 + 16 * (i as usize & 7);
    let mut b = [0u8; 8];
    b.copy_from_slice(&fx[o..o + 8]);
    u64::from_le_bytes(b)
}

fn set_mm(fx: &mut [u8; 512], i: u8, v: u64) {
    let o = FX_ST0 + 16 * (i as usize & 7);
    fx[o..o + 8].copy_from_slice(&v.to_le_bytes());
    fx[o + 8] = 0xff;
    fx[o + 9] = 0xff;
}

fn read_gpr(regs: &Regs, i: u8, size: u8) -> u64 {
    let v = regs.gpr[(i & 15) as usize];
    match size {
        1 => v & 0xff,
        2 => v & 0xffff,
        4 => v & 0xffff_ffff,
        _ => v,
    }
}

fn write_gpr(regs: &mut Regs, i: u8, size: u8, val: u64) {
    let r = &mut regs.gpr[(i & 15) as usize];
    match size {
        2 => *r = (*r & !0xffff) | (val & 0xffff),
        4 => *r = val & 0xffff_ffff,
        _ => *r = val,
    }
}

fn mem_val(insn: &Insn, n: usize) -> u64 {
    let mut b = [0u8; 8];
    let n = n.min(8);
    b[..n].copy_from_slice(&insn.mem[..n]);
    u64::from_le_bytes(b)
}

fn set_store(insn: &mut Insn, val: u64, n: u8) {
    insn.store = val.to_le_bytes();
    insn.store_len = n;
}

fn bswap(v: u64, n: u8) -> u64 {
    match n {
        2 => (v as u16).swap_bytes() as u64,
        4 => (v as u32).swap_bytes() as u64,
        _ => v.swap_bytes(),
    }
}

pub fn gpr_ops(insn: &mut Insn, regs: &mut Regs) -> i32 {
    let n = insn.opsize;
    match insn.op {
        Op::Crc32b | Op::Crc32v => {
            let sz = if insn.op == Op::Crc32b { 1 } else { n };
            let src = if insn.is_mem != 0 {
                mem_val(insn, sz as usize)
            } else if sz == 1 && insn.rex == 0 && (4..8).contains(&insn.rm) {
                // AH, CH, DH, BH
                (regs.gpr[(insn.rm - 4) as usize] >> 8) & 0xff
            } else {
                read_gpr(regs, insn.rm, sz)
            };
            let crc = regs.gpr[(insn.reg & 15) as usize] as u32;
            let r = crc32c(crc, src, sz as usize);
            write_gpr(regs, insn.reg, 4, r as u64);
        }
        Op::Popcnt => {
            let src = if insn.is_mem != 0 { mem_val(insn, n as usize) } else { read_gpr(regs, insn.rm, n) };
            write_gpr(regs, insn.reg, n, src.count_ones() as u64);
            regs.rflags &= !ARITH;
            if src == 0 {
                regs.rflags |= ZF;
            }
        }
        Op::MovbeLoad => {
            let v = bswap(mem_val(insn, n as usize), n);
            write_gpr(regs, insn.reg, n, v);
        }
        Op::MovbeStore => {
            let v = bswap(read_gpr(regs, insn.reg, n), n);
            set_store(insn, v, n);
        }
        _ => return SLOP_UNHANDLED,
    }
    SLOP_OK
}

// ---------------------------------------------------------------- SSSE3 ---

/// SSSE3 binary ops on `nb` bytes (8 = MMX, 16 = XMM).  `d` is the
/// destination/first operand, `s` the source.
fn ssse3(op: Op, d: &V, s: &V, nb: usize, imm: u8) -> V {
    let mut r = V::ZERO;
    let nw = nb / 2;
    let nd = nb / 4;
    match op {
        Op::Pshufb => {
            let m = nb - 1;
            for i in 0..nb {
                let c = s.b(i);
                r.set_b(i, if c & 0x80 != 0 { 0 } else { d.b(c as usize & m) });
            }
        }
        Op::Phaddw | Op::Phsubw | Op::Phaddsw | Op::Phsubsw => {
            let h = nw / 2;
            for i in 0..h {
                for (src, off) in [(d, 0), (s, h)] {
                    let a = src.sw(2 * i) as i32;
                    let b = src.sw(2 * i + 1) as i32;
                    let v = match op {
                        Op::Phaddw => (a + b) as u16,
                        Op::Phsubw => (a - b) as u16,
                        Op::Phaddsw => sat_i16(a + b),
                        _ => sat_i16(a - b),
                    };
                    r.set_w(off + i, v);
                }
            }
        }
        Op::Phaddd | Op::Phsubd => {
            let h = nd / 2;
            for i in 0..h {
                for (src, off) in [(d, 0), (s, h)] {
                    let a = src.d(2 * i);
                    let b = src.d(2 * i + 1);
                    let v = if op == Op::Phaddd { a.wrapping_add(b) } else { a.wrapping_sub(b) };
                    r.set_d(off + i, v);
                }
            }
        }
        Op::Pmaddubsw => {
            for i in 0..nw {
                let p0 = d.b(2 * i) as i32 * s.sb(2 * i) as i32;
                let p1 = d.b(2 * i + 1) as i32 * s.sb(2 * i + 1) as i32;
                r.set_w(i, sat_i16(p0 + p1));
            }
        }
        Op::Psignb => {
            for i in 0..nb {
                let c = s.sb(i);
                let v = d.b(i);
                r.set_b(i, if c < 0 { v.wrapping_neg() } else if c == 0 { 0 } else { v });
            }
        }
        Op::Psignw => {
            for i in 0..nw {
                let c = s.sw(i);
                let v = d.w(i);
                r.set_w(i, if c < 0 { v.wrapping_neg() } else if c == 0 { 0 } else { v });
            }
        }
        Op::Psignd => {
            for i in 0..nd {
                let c = s.sd(i);
                let v = d.d(i);
                r.set_d(i, if c < 0 { v.wrapping_neg() } else if c == 0 { 0 } else { v });
            }
        }
        Op::Pmulhrsw => {
            for i in 0..nw {
                let p = d.sw(i) as i32 * s.sw(i) as i32;
                r.set_w(i, (((p >> 14) + 1) >> 1) as u16);
            }
        }
        Op::Pabsb => {
            for i in 0..nb {
                r.set_b(i, s.sb(i).unsigned_abs());
            }
        }
        Op::Pabsw => {
            for i in 0..nw {
                r.set_w(i, s.sw(i).unsigned_abs());
            }
        }
        Op::Pabsd => {
            for i in 0..nd {
                r.set_d(i, s.sd(i).unsigned_abs());
            }
        }
        Op::Palignr => {
            // (d:s) >> imm*8, low nb bytes
            let sh = imm as usize;
            for i in 0..nb {
                let k = i + sh;
                let v = if k < nb {
                    s.b(k)
                } else if k < 2 * nb {
                    d.b(k - nb)
                } else {
                    0
                };
                r.set_b(i, v);
            }
        }
        _ => {}
    }
    r
}

// --------------------------------------------------------------- SSE4.x ---

fn set_flags(regs: &mut Regs, set: u64) {
    regs.rflags = (regs.rflags & !ARITH) | set;
}

pub fn execute(insn: &mut Insn, regs: &mut Regs, fx: &mut [u8; 512]) -> i32 {
    let op = insn.op;
    if !op.needs_fpu() {
        return gpr_ops(insn, regs);
    }

    if insn.mmx != 0 {
        mmx_enter(fx);
        let d = V::from_u64(mm(fx, insn.reg));
        let s = if insn.is_mem != 0 { V::from_u64(mem_val(insn, 8)) } else { V::from_u64(mm(fx, insn.rm)) };
        let r = ssse3(op, &d, &s, 8, insn.imm);
        set_mm(fx, insn.reg, r.q(0));
        return SLOP_OK;
    }

    let d = xmm(fx, insn.reg);
    let s = if insn.is_mem != 0 { V(insn.mem) } else { xmm(fx, insn.rm) };
    let imm = insn.imm;
    let mut r = V::ZERO;

    match op {
        Op::Pshufb
        | Op::Phaddw
        | Op::Phaddd
        | Op::Phaddsw
        | Op::Pmaddubsw
        | Op::Phsubw
        | Op::Phsubd
        | Op::Phsubsw
        | Op::Psignb
        | Op::Psignw
        | Op::Psignd
        | Op::Pmulhrsw
        | Op::Pabsb
        | Op::Pabsw
        | Op::Pabsd
        | Op::Palignr => r = ssse3(op, &d, &s, 16, imm),

        Op::Pblendvb => {
            let m = xmm(fx, 0);
            for i in 0..16 {
                r.set_b(i, if m.b(i) & 0x80 != 0 { s.b(i) } else { d.b(i) });
            }
        }
        Op::Blendvps => {
            let m = xmm(fx, 0);
            for i in 0..4 {
                r.set_d(i, if m.d(i) >> 31 != 0 { s.d(i) } else { d.d(i) });
            }
        }
        Op::Blendvpd => {
            let m = xmm(fx, 0);
            for i in 0..2 {
                r.set_q(i, if m.q(i) >> 63 != 0 { s.q(i) } else { d.q(i) });
            }
        }
        Op::Ptest => {
            let mut f = 0;
            if (s.q(0) & d.q(0)) | (s.q(1) & d.q(1)) == 0 {
                f |= ZF;
            }
            if (s.q(0) & !d.q(0)) | (s.q(1) & !d.q(1)) == 0 {
                f |= CF;
            }
            set_flags(regs, f);
            return SLOP_OK;
        }
        Op::Pmovsxbw => (0..8).for_each(|i| r.set_w(i, s.sb(i) as i16 as u16)),
        Op::Pmovsxbd => (0..4).for_each(|i| r.set_d(i, s.sb(i) as i32 as u32)),
        Op::Pmovsxbq => (0..2).for_each(|i| r.set_q(i, s.sb(i) as i64 as u64)),
        Op::Pmovsxwd => (0..4).for_each(|i| r.set_d(i, s.sw(i) as i32 as u32)),
        Op::Pmovsxwq => (0..2).for_each(|i| r.set_q(i, s.sw(i) as i64 as u64)),
        Op::Pmovsxdq => (0..2).for_each(|i| r.set_q(i, s.sd(i) as i64 as u64)),
        Op::Pmovzxbw => (0..8).for_each(|i| r.set_w(i, s.b(i) as u16)),
        Op::Pmovzxbd => (0..4).for_each(|i| r.set_d(i, s.b(i) as u32)),
        Op::Pmovzxbq => (0..2).for_each(|i| r.set_q(i, s.b(i) as u64)),
        Op::Pmovzxwd => (0..4).for_each(|i| r.set_d(i, s.w(i) as u32)),
        Op::Pmovzxwq => (0..2).for_each(|i| r.set_q(i, s.w(i) as u64)),
        Op::Pmovzxdq => (0..2).for_each(|i| r.set_q(i, s.d(i) as u64)),
        Op::Pmuldq => {
            for i in 0..2 {
                r.set_q(i, (d.sd(2 * i) as i64).wrapping_mul(s.sd(2 * i) as i64) as u64);
            }
        }
        Op::Pcmpeqq => (0..2).for_each(|i| r.set_q(i, if d.q(i) == s.q(i) { !0 } else { 0 })),
        Op::Pcmpgtq => (0..2).for_each(|i| r.set_q(i, if (d.q(i) as i64) > (s.q(i) as i64) { !0 } else { 0 })),
        Op::Movntdqa => r = s,
        Op::Packusdw => {
            for i in 0..4 {
                r.set_w(i, sat_u16(d.sd(i)));
                r.set_w(4 + i, sat_u16(s.sd(i)));
            }
        }
        Op::Pminsb => (0..16).for_each(|i| r.set_b(i, d.sb(i).min(s.sb(i)) as u8)),
        Op::Pmaxsb => (0..16).for_each(|i| r.set_b(i, d.sb(i).max(s.sb(i)) as u8)),
        Op::Pminuw => (0..8).for_each(|i| r.set_w(i, d.w(i).min(s.w(i)))),
        Op::Pmaxuw => (0..8).for_each(|i| r.set_w(i, d.w(i).max(s.w(i)))),
        Op::Pminsd => (0..4).for_each(|i| r.set_d(i, d.sd(i).min(s.sd(i)) as u32)),
        Op::Pmaxsd => (0..4).for_each(|i| r.set_d(i, d.sd(i).max(s.sd(i)) as u32)),
        Op::Pminud => (0..4).for_each(|i| r.set_d(i, d.d(i).min(s.d(i)))),
        Op::Pmaxud => (0..4).for_each(|i| r.set_d(i, d.d(i).max(s.d(i)))),
        Op::Pmulld => (0..4).for_each(|i| r.set_d(i, d.d(i).wrapping_mul(s.d(i)))),
        Op::Phminposuw => {
            let mut m = s.w(0);
            let mut idx = 0;
            for i in 1..8 {
                if s.w(i) < m {
                    m = s.w(i);
                    idx = i;
                }
            }
            r.set_w(0, m);
            r.set_w(1, idx as u16);
        }

        Op::Roundps | Op::Roundpd | Op::Roundss | Op::Roundsd => {
            let mx = mxcsr(fx);
            let mut flags = 0;
            match op {
                Op::Roundps => {
                    for i in 0..4 {
                        let (v, f) = fp::round32(s.d(i), imm, mx);
                        r.set_d(i, v);
                        flags |= f;
                    }
                }
                Op::Roundpd => {
                    for i in 0..2 {
                        let (v, f) = fp::round64(s.q(i), imm, mx);
                        r.set_q(i, v);
                        flags |= f;
                    }
                }
                Op::Roundss => {
                    r = d;
                    let (v, f) = fp::round32(s.d(0), imm, mx);
                    r.set_d(0, v);
                    flags = f;
                }
                _ => {
                    r = d;
                    let (v, f) = fp::round64(s.q(0), imm, mx);
                    r.set_q(0, v);
                    flags = f;
                }
            }
            if let Some(ret) = fp_flags(insn, fx, mx, flags) {
                return ret;
            }
        }
        Op::Dpps => {
            let mx = mxcsr(fx);
            let (mut a, mut b) = (d, s);
            for i in 0..4 {
                if imm & (0x10 << i) == 0 {
                    a.set_d(i, 0);
                    b.set_d(i, 0);
                }
            }
            let (v, flags) = fp::dpps(&a.0, &b.0, mx);
            if let Some(ret) = fp_flags(insn, fx, mx, flags) {
                return ret;
            }
            let v = V(v);
            for i in 0..4 {
                r.set_d(i, if imm & (1 << i) != 0 { v.d(i) } else { 0 });
            }
        }
        Op::Dppd => {
            let mx = mxcsr(fx);
            let (mut a, mut b) = (d, s);
            for i in 0..2 {
                if imm & (0x10 << i) == 0 {
                    a.set_q(i, 0);
                    b.set_q(i, 0);
                }
            }
            let (v, flags) = fp::dppd(&a.0, &b.0, mx);
            if let Some(ret) = fp_flags(insn, fx, mx, flags) {
                return ret;
            }
            let v = V(v);
            for i in 0..2 {
                r.set_q(i, if imm & (1 << i) != 0 { v.q(i) } else { 0 });
            }
        }

        Op::Blendps => (0..4).for_each(|i| r.set_d(i, if imm & (1 << i) != 0 { s.d(i) } else { d.d(i) })),
        Op::Blendpd => (0..2).for_each(|i| r.set_q(i, if imm & (1 << i) != 0 { s.q(i) } else { d.q(i) })),
        Op::Pblendw => (0..8).for_each(|i| r.set_w(i, if imm & (1 << i) != 0 { s.w(i) } else { d.w(i) })),

        Op::Pextrb | Op::Pextrw | Op::Pextrd | Op::Extractps => {
            // Source is xmm(reg); destination is r/m.
            let (v, n) = match op {
                Op::Pextrb => (d.b(imm as usize & 15) as u64, 1),
                Op::Pextrw => (d.w(imm as usize & 7) as u64, 2),
                Op::Pextrd if insn.opsize == 8 => (d.q(imm as usize & 1), 8),
                Op::Pextrd => (d.d(imm as usize & 3) as u64, 4),
                _ => (d.d(imm as usize & 3) as u64, 4),
            };
            if insn.is_mem != 0 {
                set_store(insn, v, n);
            } else {
                write_gpr(regs, insn.rm, if n == 8 { 8 } else { 4 }, v);
            }
            return SLOP_OK;
        }
        Op::Pinsrb | Op::Pinsrd => {
            let n = insn.memsz;
            let v = if insn.is_mem != 0 { mem_val(insn, n as usize) } else { read_gpr(regs, insn.rm, n) };
            r = d;
            match (op, n) {
                (Op::Pinsrb, _) => r.set_b(imm as usize & 15, v as u8),
                (_, 8) => r.set_q(imm as usize & 1, v),
                _ => r.set_d(imm as usize & 3, v as u32),
            }
        }
        Op::Insertps => {
            let v = if insn.is_mem != 0 { s.d(0) } else { s.d((imm >> 6) as usize) };
            r = d;
            r.set_d(((imm >> 4) & 3) as usize, v);
            for i in 0..4 {
                if imm & (1 << i) != 0 {
                    r.set_d(i, 0);
                }
            }
        }
        Op::Mpsadbw => {
            let ao = ((imm >> 2) & 1) as usize * 4;
            let bo = (imm & 3) as usize * 4;
            for i in 0..8 {
                let mut sum = 0u16;
                for k in 0..4 {
                    let a = d.b(ao + i + k) as i16;
                    let b = s.b(bo + k) as i16;
                    sum += (a - b).unsigned_abs();
                }
                r.set_w(i, sum);
            }
        }
        Op::Pcmpestri | Op::Pcmpestrm | Op::Pcmpistri | Op::Pcmpistrm => {
            let explicit = matches!(op, Op::Pcmpestri | Op::Pcmpestrm);
            let lens = if explicit { Some((regs.gpr[0], regs.gpr[2])) } else { None };
            let res = pcmpstr(&d, &s, imm, lens, insn.rexw != 0);
            let mut f = 0;
            if res.cf {
                f |= CF;
            }
            if res.zf {
                f |= ZF;
            }
            if res.sf {
                f |= SF;
            }
            if res.of {
                f |= OF;
            }
            set_flags(regs, f);
            if matches!(op, Op::Pcmpestri | Op::Pcmpistri) {
                let idx = if res.res == 0 {
                    res.n as u64
                } else if imm & 0x40 != 0 {
                    15 - res.res.leading_zeros() as u64
                } else {
                    res.res.trailing_zeros() as u64
                };
                write_gpr(regs, 1, 4, idx);
            } else {
                let mut m = V::ZERO;
                if imm & 0x40 == 0 {
                    m.set_w(0, res.res);
                } else if res.n == 16 {
                    (0..16).for_each(|i| m.set_b(i, if res.res & (1 << i) != 0 { 0xff } else { 0 }));
                } else {
                    (0..8).for_each(|i| m.set_w(i, if res.res & (1 << i) != 0 { 0xffff } else { 0 }));
                }
                set_xmm(fx, 0, &m);
            }
            return SLOP_OK;
        }
        _ => return SLOP_UNHANDLED,
    }
    set_xmm(fx, insn.reg, &r);
    SLOP_OK
}

/// Merge raised SIMD FP flags into MXCSR.  Returns `Some(SLOP_FPE)` when an
/// unmasked exception was raised (destination must then stay unmodified).
fn fp_flags(insn: &mut Insn, fx: &mut [u8; 512], mx: u32, flags: u32) -> Option<i32> {
    set_mxcsr(fx, mx | flags);
    let unmasked = flags & !(mx >> 7) & fp::FLAGS;
    if unmasked != 0 {
        insn.fpe_flags = unmasked;
        return Some(SLOP_FPE);
    }
    None
}
