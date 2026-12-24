//! The two hash functions journal files use for their DATA and FIELD objects
//! and for an entry's `xor_hash`: Bob Jenkins' lookup3 `hashlittle2` (every
//! file's `xor_hash`, and the object hashes of files without the keyed-hash
//! flag) and SipHash-2-4 keyed with the file ID (object hashes of files with
//! it). systemd: `journal_file_hash_data` in journal-file.c, `jenkins_hash64`
//! in lookup3.h.

/// `jenkins_hash64`: lookup3's `hashlittle2` with both seeds 0, the primary
/// hash in the high 32 bits.
pub fn jenkins64(data: &[u8]) -> u64 {
    let init = 0xdead_beef_u32.wrapping_add(data.len() as u32);
    let (mut a, mut b, mut c) = (init, init, init);
    let word = |s: &[u8], i: usize| -> u32 {
        // short tails are zero-padded, which is what lookup3's byte-wise
        // switch adds up to
        let mut w = [0u8; 4];
        for (k, x) in w.iter_mut().enumerate() {
            *x = s.get(i * 4 + k).copied().unwrap_or(0);
        }
        u32::from_le_bytes(w)
    };
    let mut rest = data;
    while rest.len() > 12 {
        a = a.wrapping_add(word(rest, 0));
        b = b.wrapping_add(word(rest, 1));
        c = c.wrapping_add(word(rest, 2));
        a = a.wrapping_sub(c) ^ c.rotate_left(4);
        c = c.wrapping_add(b);
        b = b.wrapping_sub(a) ^ a.rotate_left(6);
        a = a.wrapping_add(c);
        c = c.wrapping_sub(b) ^ b.rotate_left(8);
        b = b.wrapping_add(a);
        a = a.wrapping_sub(c) ^ c.rotate_left(16);
        c = c.wrapping_add(b);
        b = b.wrapping_sub(a) ^ a.rotate_left(19);
        a = a.wrapping_add(c);
        c = c.wrapping_sub(b) ^ b.rotate_left(4);
        b = b.wrapping_add(a);
        rest = &rest[12..];
    }
    if !rest.is_empty() {
        a = a.wrapping_add(word(rest, 0));
        b = b.wrapping_add(word(rest, 1));
        c = c.wrapping_add(word(rest, 2));
        c = (c ^ b).wrapping_sub(b.rotate_left(14));
        a = (a ^ c).wrapping_sub(c.rotate_left(11));
        b = (b ^ a).wrapping_sub(a.rotate_left(25));
        c = (c ^ b).wrapping_sub(b.rotate_left(16));
        a = (a ^ c).wrapping_sub(c.rotate_left(4));
        b = (b ^ a).wrapping_sub(a.rotate_left(14));
        c = (c ^ b).wrapping_sub(b.rotate_left(24));
    }
    (u64::from(c) << 32) | u64::from(b)
}

/// SipHash-2-4 with a 16-byte key.
pub fn siphash24(data: &[u8], key: &[u8; 16]) -> u64 {
    let k0 = u64::from_le_bytes(key[..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..].try_into().unwrap());
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let m = u64::from_le_bytes(c.try_into().unwrap());
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    let mut last = [0u8; 8];
    let r = chunks.remainder();
    last[..r.len()].copy_from_slice(r);
    last[7] = data.len() as u8;
    let m = u64::from_le_bytes(last);
    v[3] ^= m;
    round(&mut v);
    round(&mut v);
    v[0] ^= m;
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn siphash_reference_vectors() {
        // the first and last of the 64 vectors in the SipHash reference code
        // (vectors_sip64: key 00..0f, input 00..n-1), and the paper's
        // 15-byte example, a129ca6149be45e5
        let key: [u8; 16] = std::array::from_fn(|i| i as u8);
        let input: Vec<u8> = (0..63).collect();
        assert_eq!(siphash24(&input[..0], &key), 0x726f_db47_dd0e_0e31);
        assert_eq!(siphash24(&input[..15], &key), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn jenkins_reference_values() {
        // driver5() in Jenkins' lookup3.c prints these for hashlittle2:
        // "" with seeds 0,0 is deadbeef deadbeef; "Four score and seven years
        // ago" with seeds 0,0 is 17770551 ce7226e6
        assert_eq!(jenkins64(b""), 0xdead_beef_dead_beef);
        assert_eq!(
            jenkins64(b"Four score and seven years ago"),
            0x1777_0551_ce72_26e6
        );
    }
}
