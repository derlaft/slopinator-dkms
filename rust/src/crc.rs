// SPDX-License-Identifier: GPL-2.0
//! CRC32C (Castagnoli) as computed by the SSE4.2 CRC32 instruction:
//! reflected polynomial 0x82F63B78, no pre/post inversion.

const POLY: u32 = 0x82f6_3b78;

const fn make_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ POLY } else { c >> 1 };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut n = 1;
    while n < 8 {
        let mut i = 0;
        while i < 256 {
            let prev = t[n - 1][i];
            t[n][i] = (prev >> 8) ^ t[0][(prev & 0xff) as usize];
            i += 1;
        }
        n += 1;
    }
    t
}

static T: [[u32; 256]; 8] = make_tables();

/// Feed the low `n` bytes (1, 2, 4 or 8) of `data`, least significant first.
pub fn crc32c(mut crc: u32, data: u64, n: usize) -> u32 {
    match n {
        8 => {
            let lo = crc ^ (data as u32);
            let hi = (data >> 32) as u32;
            T[7][(lo & 0xff) as usize]
                ^ T[6][((lo >> 8) & 0xff) as usize]
                ^ T[5][((lo >> 16) & 0xff) as usize]
                ^ T[4][(lo >> 24) as usize]
                ^ T[3][(hi & 0xff) as usize]
                ^ T[2][((hi >> 8) & 0xff) as usize]
                ^ T[1][((hi >> 16) & 0xff) as usize]
                ^ T[0][(hi >> 24) as usize]
        }
        4 => {
            let x = crc ^ (data as u32);
            T[3][(x & 0xff) as usize]
                ^ T[2][((x >> 8) & 0xff) as usize]
                ^ T[1][((x >> 16) & 0xff) as usize]
                ^ T[0][(x >> 24) as usize]
        }
        _ => {
            let mut k = 0;
            while k < n && k < 8 {
                let b = (data >> (8 * k)) as u8;
                crc = (crc >> 8) ^ T[0][((crc ^ b as u32) & 0xff) as usize];
                k += 1;
            }
            crc
        }
    }
}
