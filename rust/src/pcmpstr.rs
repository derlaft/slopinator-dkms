// SPDX-License-Identifier: GPL-2.0
//! PCMPESTRI / PCMPESTRM / PCMPISTRI / PCMPISTRM (SSE4.2 string compare).

use crate::vec::V;

pub struct StrResult {
    /// IntRes2, one bit per element.
    pub res: u16,
    /// Number of elements (8 or 16).
    pub n: usize,
    pub cf: bool,
    pub zf: bool,
    pub sf: bool,
    pub of: bool,
}

#[inline]
fn elem(v: &V, i: usize, words: bool, signed: bool) -> i32 {
    match (words, signed) {
        (false, false) => v.b(i) as i32,
        (false, true) => v.sb(i) as i32,
        (true, false) => v.w(i) as i32,
        (true, true) => v.sw(i) as i32,
    }
}

fn implicit_len(v: &V, n: usize, words: bool) -> usize {
    for i in 0..n {
        if elem(v, i, words, false) == 0 {
            return i;
        }
    }
    n
}

/// Explicit length: absolute value of the (sign-extended) register, saturated.
fn explicit_len(r: u64, rexw: bool, n: usize) -> usize {
    let v: i64 = if rexw { r as i64 } else { r as u32 as i32 as i64 };
    let a = v.unsigned_abs();
    if a > n as u64 {
        n
    } else {
        a as usize
    }
}

/// `a` is the first operand (xmm1), `b` the second (xmm2/m128).
/// `lens` is `None` for the implicit-length forms, else (RAX, RDX).
pub fn pcmpstr(a: &V, b: &V, imm: u8, lens: Option<(u64, u64)>, rexw: bool) -> StrResult {
    let words = imm & 1 != 0;
    let signed = imm & 2 != 0;
    let n: usize = if words { 8 } else { 16 };
    let (la, lb) = match lens {
        None => (implicit_len(a, n, words), implicit_len(b, n, words)),
        Some((ra, rd)) => (explicit_len(ra, rexw, n), explicit_len(rd, rexw, n)),
    };
    let agg = (imm >> 2) & 3;
    let mut int1: u16 = 0;
    match agg {
        0 => {
            // equal any
            for j in 0..lb {
                let bj = elem(b, j, words, signed);
                for i in 0..la {
                    if elem(a, i, words, signed) == bj {
                        int1 |= 1 << j;
                        break;
                    }
                }
            }
        }
        1 => {
            // ranges: a[i] <= b[j] <= a[i+1] for even i
            for j in 0..lb {
                let bj = elem(b, j, words, signed);
                let mut i = 0;
                while i + 1 < la {
                    let lo = elem(a, i, words, signed);
                    let hi = elem(a, i + 1, words, signed);
                    if lo <= bj && bj <= hi {
                        int1 |= 1 << j;
                        break;
                    }
                    i += 2;
                }
            }
        }
        2 => {
            // equal each
            for j in 0..n {
                let va = j < la;
                let vb = j < lb;
                let r = match (va, vb) {
                    (false, false) => true,
                    (true, true) => elem(a, j, words, signed) == elem(b, j, words, signed),
                    _ => false,
                };
                if r {
                    int1 |= 1 << j;
                }
            }
        }
        _ => {
            // equal ordered (substring search for a in b)
            for j in 0..n {
                let mut r = true;
                let mut k = 0;
                while k < n - j {
                    let va = k < la;
                    let vb = j + k < lb;
                    let eq = if !va {
                        true
                    } else if !vb {
                        false
                    } else {
                        elem(a, k, words, signed) == elem(b, j + k, words, signed)
                    };
                    if !eq {
                        r = false;
                        break;
                    }
                    k += 1;
                }
                if r {
                    int1 |= 1 << j;
                }
            }
        }
    }
    let full: u16 = if n == 16 { 0xffff } else { 0xff };
    let valid_b: u16 = if lb >= 16 { 0xffff } else { ((1u32 << lb) - 1) as u16 };
    let int2 = match (imm >> 4) & 3 {
        1 => !int1 & full,
        3 => (int1 ^ valid_b) & full,
        _ => int1,
    };
    StrResult {
        res: int2,
        n,
        cf: int2 != 0,
        zf: lb < n,
        sf: la < n,
        of: int2 & 1 != 0,
    }
}
