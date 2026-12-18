// SPDX-License-Identifier: GPL-2.0
//! 128-bit vector value with little-endian lane accessors.
//! Indices are masked so the compiler can drop bounds checks.

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct V(pub [u8; 16]);

impl V {
    pub const ZERO: V = V([0; 16]);

    #[inline(always)]
    pub fn b(&self, i: usize) -> u8 {
        self.0[i & 15]
    }
    #[inline(always)]
    pub fn sb(&self, i: usize) -> i8 {
        self.0[i & 15] as i8
    }
    #[inline(always)]
    pub fn set_b(&mut self, i: usize, v: u8) {
        self.0[i & 15] = v;
    }
    #[inline(always)]
    pub fn w(&self, i: usize) -> u16 {
        let i = (i & 7) * 2;
        u16::from_le_bytes([self.0[i], self.0[i + 1]])
    }
    #[inline(always)]
    pub fn sw(&self, i: usize) -> i16 {
        self.w(i) as i16
    }
    #[inline(always)]
    pub fn set_w(&mut self, i: usize, v: u16) {
        let i = (i & 7) * 2;
        let b = v.to_le_bytes();
        self.0[i] = b[0];
        self.0[i + 1] = b[1];
    }
    #[inline(always)]
    pub fn d(&self, i: usize) -> u32 {
        let i = (i & 3) * 4;
        u32::from_le_bytes([self.0[i], self.0[i + 1], self.0[i + 2], self.0[i + 3]])
    }
    #[inline(always)]
    pub fn sd(&self, i: usize) -> i32 {
        self.d(i) as i32
    }
    #[inline(always)]
    pub fn set_d(&mut self, i: usize, v: u32) {
        let i = (i & 3) * 4;
        self.0[i..i + 4].copy_from_slice(&v.to_le_bytes());
    }
    #[inline(always)]
    pub fn q(&self, i: usize) -> u64 {
        let i = (i & 1) * 8;
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.0[i..i + 8]);
        u64::from_le_bytes(b)
    }
    #[inline(always)]
    pub fn set_q(&mut self, i: usize, v: u64) {
        let i = (i & 1) * 8;
        self.0[i..i + 8].copy_from_slice(&v.to_le_bytes());
    }
    #[inline(always)]
    pub fn from_q(lo: u64, hi: u64) -> V {
        let mut v = V::ZERO;
        v.set_q(0, lo);
        v.set_q(1, hi);
        v
    }
    #[inline(always)]
    pub fn from_u64(lo: u64) -> V {
        let mut v = V::ZERO;
        v.set_q(0, lo);
        v
    }
}

#[inline(always)]
pub fn sat_i16(x: i32) -> u16 {
    x.clamp(i16::MIN as i32, i16::MAX as i32) as i16 as u16
}

#[inline(always)]
pub fn sat_u16(x: i32) -> u16 {
    x.clamp(0, u16::MAX as i32) as u16
}
