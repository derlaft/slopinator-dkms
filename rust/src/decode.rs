// SPDX-License-Identifier: GPL-2.0
//! Instruction decoder for the legacy-encoded SSSE3 / SSE4.1 / SSE4.2 opcodes,
//! POPCNT and MOVBE, in 64-bit and 32-bit (compatibility) mode.

use crate::{Insn, Regs, SLOP_NEED_MORE, SLOP_OK, SLOP_UNHANDLED};

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Invalid = 0,
    // SSSE3 (also MMX forms)
    Pshufb,
    Phaddw,
    Phaddd,
    Phaddsw,
    Pmaddubsw,
    Phsubw,
    Phsubd,
    Phsubsw,
    Psignb,
    Psignw,
    Psignd,
    Pmulhrsw,
    Pabsb,
    Pabsw,
    Pabsd,
    Palignr,
    // SSE4.1, 0F 38
    Pblendvb,
    Blendvps,
    Blendvpd,
    Ptest,
    Pmovsxbw,
    Pmovsxbd,
    Pmovsxbq,
    Pmovsxwd,
    Pmovsxwq,
    Pmovsxdq,
    Pmuldq,
    Pcmpeqq,
    Movntdqa,
    Packusdw,
    Pmovzxbw,
    Pmovzxbd,
    Pmovzxbq,
    Pmovzxwd,
    Pmovzxwq,
    Pmovzxdq,
    Pminsb,
    Pminsd,
    Pminuw,
    Pminud,
    Pmaxsb,
    Pmaxsd,
    Pmaxuw,
    Pmaxud,
    Pmulld,
    Phminposuw,
    // SSE4.1, 0F 3A
    Roundps,
    Roundpd,
    Roundss,
    Roundsd,
    Blendps,
    Blendpd,
    Pblendw,
    Pextrb,
    Pextrw,
    Pextrd,
    Extractps,
    Pinsrb,
    Insertps,
    Pinsrd,
    Dpps,
    Dppd,
    Mpsadbw,
    // SSE4.2
    Pcmpgtq,
    Pcmpestrm,
    Pcmpestri,
    Pcmpistrm,
    Pcmpistri,
    Crc32b,
    Crc32v,
    // misc
    Popcnt,
    MovbeLoad,
    MovbeStore,
}

impl Op {
    /// Memory operand is a source (as opposed to a pure destination).
    pub fn reads_mem(self) -> bool {
        !matches!(self, Op::Pextrb | Op::Pextrw | Op::Pextrd | Op::Extractps | Op::MovbeStore)
    }

    pub fn needs_fpu(self) -> bool {
        !matches!(self, Op::Crc32b | Op::Crc32v | Op::Popcnt | Op::MovbeLoad | Op::MovbeStore)
    }
}

fn ssse3_op(b: u8) -> Op {
    match b {
        0x00 => Op::Pshufb,
        0x01 => Op::Phaddw,
        0x02 => Op::Phaddd,
        0x03 => Op::Phaddsw,
        0x04 => Op::Pmaddubsw,
        0x05 => Op::Phsubw,
        0x06 => Op::Phsubd,
        0x07 => Op::Phsubsw,
        0x08 => Op::Psignb,
        0x09 => Op::Psignw,
        0x0a => Op::Psignd,
        0x0b => Op::Pmulhrsw,
        0x1c => Op::Pabsb,
        0x1d => Op::Pabsw,
        0x1e => Op::Pabsd,
        _ => Op::Invalid,
    }
}

fn map38_66(b: u8) -> Op {
    match b {
        0x10 => Op::Pblendvb,
        0x14 => Op::Blendvps,
        0x15 => Op::Blendvpd,
        0x17 => Op::Ptest,
        0x20 => Op::Pmovsxbw,
        0x21 => Op::Pmovsxbd,
        0x22 => Op::Pmovsxbq,
        0x23 => Op::Pmovsxwd,
        0x24 => Op::Pmovsxwq,
        0x25 => Op::Pmovsxdq,
        0x28 => Op::Pmuldq,
        0x29 => Op::Pcmpeqq,
        0x2a => Op::Movntdqa,
        0x2b => Op::Packusdw,
        0x30 => Op::Pmovzxbw,
        0x31 => Op::Pmovzxbd,
        0x32 => Op::Pmovzxbq,
        0x33 => Op::Pmovzxwd,
        0x34 => Op::Pmovzxwq,
        0x35 => Op::Pmovzxdq,
        0x37 => Op::Pcmpgtq,
        0x38 => Op::Pminsb,
        0x39 => Op::Pminsd,
        0x3a => Op::Pminuw,
        0x3b => Op::Pminud,
        0x3c => Op::Pmaxsb,
        0x3d => Op::Pmaxsd,
        0x3e => Op::Pmaxuw,
        0x3f => Op::Pmaxud,
        0x40 => Op::Pmulld,
        0x41 => Op::Phminposuw,
        _ => Op::Invalid,
    }
}

fn map3a_66(b: u8) -> Op {
    match b {
        0x08 => Op::Roundps,
        0x09 => Op::Roundpd,
        0x0a => Op::Roundss,
        0x0b => Op::Roundsd,
        0x0c => Op::Blendps,
        0x0d => Op::Blendpd,
        0x0e => Op::Pblendw,
        0x0f => Op::Palignr,
        0x14 => Op::Pextrb,
        0x15 => Op::Pextrw,
        0x16 => Op::Pextrd,
        0x17 => Op::Extractps,
        0x20 => Op::Pinsrb,
        0x21 => Op::Insertps,
        0x22 => Op::Pinsrd,
        0x40 => Op::Dpps,
        0x41 => Op::Dppd,
        0x42 => Op::Mpsadbw,
        0x60 => Op::Pcmpestrm,
        0x61 => Op::Pcmpestri,
        0x62 => Op::Pcmpistrm,
        0x63 => Op::Pcmpistri,
        _ => Op::Invalid,
    }
}

/// Size of the memory operand in bytes.
fn mem_size(op: Op, opsize: u8, mmx: bool) -> u8 {
    if mmx {
        return 8;
    }
    match op {
        Op::Pmovsxbw | Op::Pmovsxwd | Op::Pmovsxdq | Op::Pmovzxbw | Op::Pmovzxwd | Op::Pmovzxdq => 8,
        Op::Pmovsxbd | Op::Pmovsxwq | Op::Pmovzxbd | Op::Pmovzxwq => 4,
        Op::Pmovsxbq | Op::Pmovzxbq => 2,
        Op::Roundss | Op::Insertps | Op::Extractps => 4,
        Op::Roundsd => 8,
        Op::Pextrb | Op::Pinsrb | Op::Crc32b => 1,
        Op::Pextrw => 2,
        Op::Pextrd | Op::Pinsrd | Op::Crc32v | Op::Popcnt | Op::MovbeLoad | Op::MovbeStore => opsize,
        _ => 16,
    }
}

pub fn decode(insn: &mut Insn, regs: &Regs, code: &[u8], cb: *mut core::ffi::c_void) -> i32 {
    // SAFETY: Insn is plain old data; all-zero is valid (Op::Invalid == 0).
    unsafe { core::ptr::write_bytes(insn as *mut Insn, 0, 1) };

    let mode64 = regs.mode64 != 0;
    let avail = code.len().min(15);
    macro_rules! get {
        ($i:expr) => {{
            let i = $i;
            if i >= avail {
                return if code.len() < 15 { SLOP_NEED_MORE } else { SLOP_UNHANDLED };
            }
            code[i]
        }};
    }

    let mut i = 0usize;
    let (mut p66, mut pf2, mut pf3, mut a32, mut lock) = (false, false, false, false, false);
    let mut seg: u8 = 0xff;
    let mut rex: u8 = 0;
    loop {
        let b = get!(i);
        match b {
            0x66 => p66 = true,
            0x67 => a32 = true,
            0xf2 => pf2 = true,
            0xf3 => pf3 = true,
            0xf0 => lock = true,
            0x26 | 0x2e | 0x36 | 0x3e => seg = (b >> 3) & 3,
            0x64 => seg = 4,
            0x65 => seg = 5,
            0x40..=0x4f if mode64 => {
                rex = b;
                i += 1;
                continue;
            }
            _ => break,
        }
        // A legacy prefix after REX makes the REX prefix ignored.
        rex = 0;
        i += 1;
    }
    if lock || (pf2 && pf3) {
        return SLOP_UNHANDLED;
    }
    if get!(i) != 0x0f {
        return SLOP_UNHANDLED;
    }
    i += 1;
    let b1 = get!(i);
    i += 1;

    let rexw = rex & 8 != 0;
    let none = !p66 && !pf2 && !pf3;
    let only66 = p66 && !pf2 && !pf3;
    let gpr_opsize: u8 = if rexw {
        8
    } else if p66 {
        2
    } else {
        4
    };

    let mut mmx = false;
    let mut has_imm = false;
    let mut opsize = 4u8;
    let op = match b1 {
        0x38 => {
            let b = get!(i);
            i += 1;
            match b {
                0x00..=0x0b | 0x1c..=0x1e => {
                    if none {
                        mmx = true;
                    } else if !only66 {
                        return SLOP_UNHANDLED;
                    }
                    ssse3_op(b)
                }
                0xf0 | 0xf1 => {
                    opsize = gpr_opsize;
                    if pf2 {
                        if b == 0xf0 {
                            Op::Crc32b
                        } else {
                            Op::Crc32v
                        }
                    } else if pf3 {
                        return SLOP_UNHANDLED;
                    } else if b == 0xf0 {
                        Op::MovbeLoad
                    } else {
                        Op::MovbeStore
                    }
                }
                _ => {
                    if !only66 {
                        return SLOP_UNHANDLED;
                    }
                    map38_66(b)
                }
            }
        }
        0x3a => {
            let b = get!(i);
            i += 1;
            has_imm = true;
            if b == 0x0f && none {
                mmx = true;
            } else if !only66 {
                return SLOP_UNHANDLED;
            }
            let op = map3a_66(b);
            if matches!(op, Op::Pextrd | Op::Pinsrd) {
                opsize = if rexw { 8 } else { 4 };
            }
            op
        }
        0xb8 => {
            if !pf3 {
                return SLOP_UNHANDLED;
            }
            opsize = gpr_opsize;
            Op::Popcnt
        }
        _ => return SLOP_UNHANDLED,
    };
    if op == Op::Invalid {
        return SLOP_UNHANDLED;
    }

    // ModRM / SIB / displacement
    let modrm = get!(i);
    i += 1;
    let md = modrm >> 6;
    let mut reg = ((modrm >> 3) & 7) | ((rex & 4) << 1);
    let rm_low = modrm & 7;
    let mut rm = 0u8;
    let is_mem = md != 3;
    let mut disp: u64 = 0;
    let mut base: Option<u8> = None;
    let mut index: Option<(u8, u8)> = None;
    let mut riprel = false;
    if !is_mem {
        rm = rm_low | ((rex & 1) << 3);
    } else {
        if !mode64 && a32 {
            // 16-bit addressing in a 32-bit code segment: not supported.
            return SLOP_UNHANDLED;
        }
        let mut disp32 = md == 2;
        if rm_low == 4 {
            let sib = get!(i);
            i += 1;
            let idx = ((sib >> 3) & 7) | ((rex & 2) << 2);
            if idx != 4 {
                index = Some((idx, sib >> 6));
            }
            if sib & 7 == 5 && md == 0 {
                disp32 = true;
            } else {
                base = Some((sib & 7) | ((rex & 1) << 3));
            }
        } else if rm_low == 5 && md == 0 {
            riprel = mode64;
            disp32 = true;
        } else {
            base = Some(rm_low | ((rex & 1) << 3));
        }
        if md == 1 {
            disp = get!(i) as i8 as i64 as u64;
            i += 1;
        } else if disp32 {
            let d = [get!(i), get!(i + 1), get!(i + 2), get!(i + 3)];
            disp = i32::from_le_bytes(d) as i64 as u64;
            i += 4;
        }
    }
    let imm = if has_imm {
        let v = get!(i);
        i += 1;
        v
    } else {
        0
    };
    if i > 15 {
        return SLOP_UNHANDLED;
    }

    // Operand validity checks.
    match op {
        Op::Movntdqa | Op::MovbeLoad | Op::MovbeStore if !is_mem => return SLOP_UNHANDLED,
        _ => {}
    }
    if mmx {
        reg &= 7;
        rm &= 7;
    }

    let mut ea = 0u64;
    if is_mem {
        let addr32 = !mode64 || a32;
        if riprel {
            ea = regs.rip.wrapping_add(i as u64).wrapping_add(disp);
        } else {
            ea = disp;
            if let Some(b) = base {
                ea = ea.wrapping_add(regs.gpr[(b & 15) as usize]);
            }
            if let Some((x, s)) = index {
                ea = ea.wrapping_add(regs.gpr[(x & 15) as usize] << s);
            }
        }
        if addr32 {
            ea &= 0xffff_ffff;
        }
        // Only FS and GS have a non-zero base in Linux user space.
        match seg {
            4 | 5 => ea = ea.wrapping_add(unsafe { crate::slop_seg_base(cb, seg as u32) }),
            _ => {}
        }
        if !mode64 {
            ea &= 0xffff_ffff;
        }
    }

    insn.len = i as u8;
    insn.op = op;
    insn.opsize = opsize;
    insn.is_mem = is_mem as u8;
    insn.ea = ea;
    insn.reg = reg;
    insn.rm = rm;
    insn.imm = imm;
    insn.memsz = mem_size(op, opsize, mmx);
    insn.rex = (rex != 0) as u8;
    insn.mmx = mmx as u8;
    insn.rexw = rexw as u8;
    SLOP_OK
}
