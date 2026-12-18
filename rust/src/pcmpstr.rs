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

/// Bit i set iff element i of the vector `x` is zero (SWAR, exact).
#[inline]
fn zero_lanes(x: &V, words: bool) -> u16 {
    let (lo, hi) = (x.q(0), x.q(1));
    if words {
        #[inline]
        fn z(v: u64) -> u64 {
            const L: u64 = 0x7fff_7fff_7fff_7fff;
            // bit 15 of each word set iff the word is zero
            !(((v & L).wrapping_add(L)) | v | L)
        }
        // gather bits 15, 31, 47, 63 into 4 bits
        #[inline]
        fn g(m: u64) -> u16 {
            (((m >> 15) & 0x0001_0001_0001_0001).wrapping_mul(0x0001_0002_0004_0008) >> 48) as u16 & 0xf
        }
        g(z(lo)) | (g(z(hi)) << 4)
    } else {
        #[inline]
        fn z(v: u64) -> u64 {
            const L: u64 = 0x7f7f_7f7f_7f7f_7f7f;
            !(((v & L).wrapping_add(L)) | v | L)
        }
        #[inline]
        fn g(m: u64) -> u16 {
            (((m >> 7) & 0x0101_0101_0101_0101).wrapping_mul(0x0102_0408_1020_4080) >> 56) as u16
        }
        g(z(lo)) | (g(z(hi)) << 8)
    }
}

/// Bit j set iff element j of `b` equals `e` (equality ignores signedness).
#[inline]
fn eq_mask(b: &V, e: u64, words: bool) -> u16 {
    let bc = if words { (e & 0xffff).wrapping_mul(0x0001_0001_0001_0001) } else { (e & 0xff).wrapping_mul(0x0101_0101_0101_0101) };
    let x = V::from_q(b.q(0) ^ bc, b.q(1) ^ bc);
    zero_lanes(&x, words)
}

#[inline]
fn raw(v: &V, i: usize, words: bool) -> u64 {
    if words {
        v.w(i) as u64
    } else {
        v.b(i) as u64
    }
}

#[inline]
fn low_bits(k: usize) -> u16 {
    if k >= 16 {
        0xffff
    } else {
        ((1u32 << k) - 1) as u16
    }
}

fn implicit_len(v: &V, n: usize, words: bool) -> usize {
    let z = zero_lanes(v, words);
    if z == 0 {
        n
    } else {
        z.trailing_zeros() as usize
    }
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
    let full: u16 = low_bits(n);
    let valid_a = low_bits(la);
    let valid_b = low_bits(lb);
    let int1: u16 = match agg {
        0 => {
            // equal any: b[j] equals some a[i], i < la
            let mut m = 0;
            for i in 0..la {
                m |= eq_mask(b, raw(a, i, words), words);
                if m & valid_b == valid_b {
                    break;
                }
            }
            m & valid_b
        }
        1 => {
            // ranges: a[i] <= b[j] <= a[i+1] for even i
            let mut ea = [0i32; 16];
            let mut eb = [0i32; 16];
            for i in 0..n {
                ea[i & 15] = elem(a, i, words, signed);
                eb[i & 15] = elem(b, i, words, signed);
            }
            let mut m = 0;
            for j in 0..lb {
                let bj = eb[j & 15];
                let mut i = 0;
                while i + 1 < la {
                    if ea[i & 15] <= bj && bj <= ea[(i + 1) & 15] {
                        m |= 1 << j;
                        break;
                    }
                    i += 2;
                }
            }
            m
        }
        2 => {
            // equal each: both valid and equal, or both invalid
            let x = V::from_q(a.q(0) ^ b.q(0), a.q(1) ^ b.q(1));
            let eq = zero_lanes(&x, words);
            ((eq & valid_a & valid_b) | (!valid_a & !valid_b)) & full
        }
        _ => {
            // equal ordered: r[j] = AND over k < la, j + k < n of
            // (j + k < lb && a[k] == b[j + k])
            let mut r = full;
            for k in 0..la {
                let e = eq_mask(b, raw(a, k, words), words) & valid_b;
                // bit j <- bit j + k; positions with j + k >= n count as match
                let tail = full & !low_bits(n - k);
                r &= (e >> k) | tail;
                // Bit j is tested for k < n - j only.  Once every bit
                // j < n - k - 1 is clear, all remaining set bits are final.
                if r & low_bits(n - k - 1) == 0 {
                    break;
                }
            }
            r
        }
    };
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
