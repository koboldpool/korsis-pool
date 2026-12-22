// Minimal 256-bit helpers for vardiff share-target math. Big-endian [u8;32] <-> [u64;4] (limb0 = LSB).

fn from_be(b: &[u8; 32]) -> [u64; 4] {
    std::array::from_fn(|i| {
        let off = (3 - i) * 8;
        u64::from_be_bytes(std::array::from_fn(|j| b[off + j]))
    })
}

fn to_be(l: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&l[3 - i].to_be_bytes());
    }
    out
}

fn cmp(a: &[u64; 4], b: &[u64; 4]) -> std::cmp::Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            std::cmp::Ordering::Equal => continue,
            o => return o,
        }
    }
    std::cmp::Ordering::Equal
}

/// `min(target << shift, limit)`. A larger target = easier shares; shifting left raises the target
/// (more frequent shares), clamped to the network's pow_limit (the easiest permissible target).
pub fn shl_clamp(target: &[u8; 32], shift: u32, limit: &[u8; 32]) -> [u8; 32] {
    if shift == 0 {
        return *target;
    }
    let l = from_be(target);
    let lim = from_be(limit);
    if shift >= 256 {
        return *limit;
    }
    // detect overflow: if the top set bit + shift >= 256 -> saturate to limit
    let msb = msb_index(&l);
    if msb + (shift as usize) >= 256 {
        return *limit;
    }
    let shifted = shl(&l, shift);
    if cmp(&shifted, &lim) == std::cmp::Ordering::Greater {
        *limit
    } else {
        to_be(&shifted)
    }
}

fn msb_index(a: &[u64; 4]) -> usize {
    for i in (0..4).rev() {
        if a[i] != 0 {
            return i * 64 + (63 - a[i].leading_zeros() as usize);
        }
    }
    0
}

fn shl(a: &[u64; 4], shift: u32) -> [u64; 4] {
    let mut out = [0u64; 4];
    let word = (shift / 64) as usize;
    let bit = shift % 64;
    for i in (word..4).rev() {
        let hi = a[i - word] << bit;
        let lo = if bit > 0 && i > word { a[i - word - 1] >> (64 - bit) } else { 0 };
        out[i] = hi | lo;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shift_zero_is_identity() {
        let t = [0x00, 0x00, 0x7F, 0xFFu8].iter().cycle().take(32).copied().collect::<Vec<_>>();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&t);
        assert_eq!(shl_clamp(&arr, 0, &[0xFFu8; 32]), arr);
    }
    #[test]
    fn clamps_to_limit() {
        let mut t = [0u8; 32];
        t[0] = 0x40; // very large already
        let mut limit = [0u8; 32];
        limit[0] = 0x0F;
        // shifting left overflows past limit -> clamp
        assert_eq!(shl_clamp(&t, 8, &limit), limit);
    }
    #[test]
    fn doubles() {
        let mut t = [0u8; 32];
        t[31] = 1; // value 1
        let r = shl_clamp(&t, 1, &[0xFFu8; 32]);
        let mut exp = [0u8; 32];
        exp[31] = 2;
        assert_eq!(r, exp);
    }
}
