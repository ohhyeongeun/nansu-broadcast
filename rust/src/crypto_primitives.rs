//! Self-contained, standards-compliant cryptographic primitives:
//! - Blake2b (RFC 7693) & Argon2id (RFC 9106)
//! - X25519 (RFC 7748)
//! - Keccak-f[1600] (SHA3-256, SHA3-512, SHAKE128, SHAKE256) & ML-KEM-768 (FIPS 203)
//! - ChaCha20 stream cipher (RFC 7539)

// ============================================================================
// Blake2b (RFC 7693)
// ============================================================================

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

#[inline]
fn blake2b_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

pub fn blake2b(data: &[u8], out_len: usize) -> Vec<u8> {
    assert!((1..=64).contains(&out_len));
    let mut h = BLAKE2B_IV;
    h[0] ^= 0x0101_0000 ^ (out_len as u64);

    let compress = |h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool| {
        let mut m = [0u64; 16];
        for i in 0..16 {
            m[i] = u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&BLAKE2B_IV);
        v[12] ^= t as u64;
        v[13] ^= (t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        for s in &BLAKE2B_SIGMA {
            blake2b_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            blake2b_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            blake2b_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            blake2b_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            blake2b_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            blake2b_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            blake2b_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            blake2b_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    };

    let mut pos = 0usize;
    let mut t = 0u128;
    while data.len().saturating_sub(pos) > 128 {
        let block: &[u8; 128] = data[pos..pos + 128].try_into().unwrap();
        t += 128;
        compress(&mut h, block, t, false);
        pos += 128;
    }
    let rem = data.len() - pos;
    let mut last_block = [0u8; 128];
    last_block[..rem].copy_from_slice(&data[pos..]);
    t += rem as u128;
    compress(&mut h, &last_block, t, true);

    let mut out = Vec::with_capacity(64);
    for word in &h {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.truncate(out_len);
    out
}

// ============================================================================
// Argon2id (RFC 9106)
// ============================================================================

fn blake2b_long(input: &[u8], out_len: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + input.len());
    buf.extend_from_slice(&(out_len as u32).to_le_bytes());
    buf.extend_from_slice(input);
    if out_len <= 64 {
        return blake2b(&buf, out_len);
    }
    let mut out = Vec::with_capacity(out_len);
    let mut v = blake2b(&buf, 64);
    out.extend_from_slice(&v[..32]);
    let mut rem = out_len - 32;
    while rem > 64 {
        v = blake2b(&v, 64);
        out.extend_from_slice(&v[..32]);
        rem -= 32;
    }
    let last = blake2b(&v, rem);
    out.extend_from_slice(&last);
    out
}

#[inline]
fn f_bla_mka(x: u64, y: u64) -> u64 {
    let xy = (x & 0xFFFF_FFFF) * (y & 0xFFFF_FFFF);
    x.wrapping_add(y).wrapping_add(xy.wrapping_shl(1))
}

#[inline]
fn argon2_g(v: &mut [u64], a: usize, b: usize, c: usize, d: usize) {
    v[a] = f_bla_mka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = f_bla_mka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = f_bla_mka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = f_bla_mka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn permute_p(s: &mut [u64; 16]) {
    argon2_g(s, 0, 4, 8, 12);
    argon2_g(s, 1, 5, 9, 13);
    argon2_g(s, 2, 6, 10, 14);
    argon2_g(s, 3, 7, 11, 15);
    argon2_g(s, 0, 5, 10, 15);
    argon2_g(s, 1, 6, 11, 12);
    argon2_g(s, 2, 7, 8, 13);
    argon2_g(s, 3, 4, 9, 14);
}

fn argon2_compress(x: &[u64; 128], y: &[u64; 128]) -> [u64; 128] {
    let mut r = [0u64; 128];
    for i in 0..128 {
        r[i] = x[i] ^ y[i];
    }
    let mut z = r;
    // Apply P row-wise (8 rows of 16 u64s)
    for row in 0..8 {
        let mut s = [0u64; 16];
        s.copy_from_slice(&z[row * 16..row * 16 + 16]);
        permute_p(&mut s);
        z[row * 16..row * 16 + 16].copy_from_slice(&s);
    }
    // Apply P column-wise (8 columns of 16 u64s: each column takes 2 u64s from each of 8 rows)
    for col in 0..8 {
        let mut s = [0u64; 16];
        for row in 0..8 {
            s[row * 2] = z[row * 16 + col * 2];
            s[row * 2 + 1] = z[row * 16 + col * 2 + 1];
        }
        permute_p(&mut s);
        for row in 0..8 {
            z[row * 16 + col * 2] = s[row * 2];
            z[row * 16 + col * 2 + 1] = s[row * 2 + 1];
        }
    }
    for i in 0..128 {
        z[i] ^= r[i];
    }
    z
}

fn bytes_to_block(b: &[u8]) -> [u64; 128] {
    let mut out = [0u64; 128];
    for i in 0..128 {
        out[i] = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    }
    out
}

fn block_to_bytes(b: &[u64; 128]) -> [u8; 1024] {
    let mut out = [0u8; 1024];
    for i in 0..128 {
        out[i * 8..i * 8 + 8].copy_from_slice(&b[i].to_le_bytes());
    }
    out
}

pub fn argon2id_hash(
    password: &[u8],
    salt: &[u8],
    time_cost: u32,
    memory_kib: u32,
    parallelism: u32,
    out_len: usize,
) -> Result<Vec<u8>, String> {
    if parallelism == 0 || time_cost == 0 || memory_kib < 8 * parallelism {
        return Err("invalid Argon2id parameters".to_string());
    }
    let p = parallelism as usize;
    let m_prime = (memory_kib as usize / (4 * p)) * (4 * p);
    let q = m_prime / p;
    let seg_len = q / 4;

    // H0
    let mut h0_in = Vec::with_capacity(64 + password.len() + salt.len());
    h0_in.extend_from_slice(&parallelism.to_le_bytes());
    h0_in.extend_from_slice(&(out_len as u32).to_le_bytes());
    h0_in.extend_from_slice(&memory_kib.to_le_bytes());
    h0_in.extend_from_slice(&time_cost.to_le_bytes());
    h0_in.extend_from_slice(&0x13u32.to_le_bytes()); // version 19
    h0_in.extend_from_slice(&2u32.to_le_bytes()); // type Argon2id = 2
    h0_in.extend_from_slice(&(password.len() as u32).to_le_bytes());
    h0_in.extend_from_slice(password);
    h0_in.extend_from_slice(&(salt.len() as u32).to_le_bytes());
    h0_in.extend_from_slice(salt);
    h0_in.extend_from_slice(&0u32.to_le_bytes()); // secret len = 0
    h0_in.extend_from_slice(&0u32.to_le_bytes()); // ad len = 0
    let h0 = blake2b(&h0_in, 64);

    let mut mem = vec![[0u64; 128]; p * q];
    for lane in 0..p {
        for idx in 0..2u32 {
            let mut inp = Vec::with_capacity(72);
            inp.extend_from_slice(&h0);
            inp.extend_from_slice(&idx.to_le_bytes());
            inp.extend_from_slice(&(lane as u32).to_le_bytes());
            let blk = blake2b_long(&inp, 1024);
            mem[lane * q + idx as usize] = bytes_to_block(&blk);
        }
    }

    let zero_block = [0u64; 128];

    for pass in 0..time_cost {
        for slice in 0..4usize {
            let data_independent = pass == 0 && slice < 2;
            for lane in 0..p {
                let mut addr_block = [0u64; 128];
                let mut input_block = [0u64; 128];
                if data_independent {
                    input_block[0] = pass as u64;
                    input_block[1] = lane as u64;
                    input_block[2] = slice as u64;
                    input_block[3] = m_prime as u64;
                    input_block[4] = time_cost as u64;
                    input_block[5] = 2u64; // Argon2id
                }
                let start_idx = if pass == 0 && slice == 0 { 2 } else { 0 };
                for index in start_idx..seg_len {
                    let cur_offset = slice * seg_len + index;
                    let prev_offset = if cur_offset == 0 { q - 1 } else { cur_offset - 1 };

                    let (j1, j2) = if data_independent {
                        if index % 128 == 0 || (pass == 0 && slice == 0 && index == 2) {
                            if index % 128 == 0 || input_block[6] == 0 {
                                input_block[6] += 1;
                                let tmp = argon2_compress(&zero_block, &input_block);
                                addr_block = argon2_compress(&zero_block, &tmp);
                            }
                        }
                        let val = addr_block[index % 128];
                        ((val & 0xFFFF_FFFF) as u32, (val >> 32) as u32)
                    } else {
                        let val = mem[lane * q + prev_offset][0];
                        ((val & 0xFFFF_FFFF) as u32, (val >> 32) as u32)
                    };

                    let mut ref_lane = (j2 as usize) % p;
                    if pass == 0 && slice == 0 {
                        ref_lane = lane;
                    }
                    let same_lane = ref_lane == lane;

                    let ref_area_size = if pass == 0 {
                        if slice == 0 {
                            index - 1
                        } else if same_lane {
                            slice * seg_len + index - 1
                        } else if index == 0 {
                            slice * seg_len - 1
                        } else {
                            slice * seg_len
                        }
                    } else if same_lane {
                        q - seg_len + index - 1
                    } else if index == 0 {
                        q - seg_len - 1
                    } else {
                        q - seg_len
                    };

                    let mut rel_pos = j1 as u64;
                    rel_pos = (rel_pos * rel_pos) >> 32;
                    rel_pos = (ref_area_size as u64)
                        - 1
                        - (((ref_area_size as u64) * rel_pos) >> 32);

                    let start_pos = if pass != 0 && slice != 3 {
                        (slice + 1) * seg_len
                    } else {
                        0
                    };
                    let ref_index = (start_pos + rel_pos as usize) % q;

                    let new_blk =
                        argon2_compress(&mem[lane * q + prev_offset], &mem[ref_lane * q + ref_index]);
                    if pass == 0 {
                        mem[lane * q + cur_offset] = new_blk;
                    } else {
                        for k in 0..128 {
                            mem[lane * q + cur_offset][k] ^= new_blk[k];
                        }
                    }
                }
            }
        }
    }

    let mut final_block = mem[q - 1];
    for lane in 1..p {
        let blk = &mem[lane * q + q - 1];
        for k in 0..128 {
            final_block[k] ^= blk[k];
        }
    }
    let final_bytes = block_to_bytes(&final_block);
    Ok(blake2b_long(&final_bytes, out_len))
}

// ============================================================================
// X25519 (RFC 7748) — 5-limb 51-bit representation mod 2^255 - 19
// ============================================================================

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

const MASK51: u64 = (1u64 << 51) - 1;

impl Fe {
    const ZERO: Self = Self([0; 5]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn from_bytes(b: &[u8; 32]) -> Self {
        let load64 = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        let l0 = load64(0) & MASK51;
        let l1 = (load64(6) >> 3) & MASK51;
        let l2 = (load64(12) >> 6) & MASK51;
        let l3 = (load64(19) >> 1) & MASK51;
        let l4 = (load64(24) >> 12) & MASK51;
        Self([l0, l1, l2, l3, l4])
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = self.0;
        // Full carry reduction
        for _ in 0..2 {
            let mut c = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c;
            c = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c;
            c = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c;
            c = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c;
            c = h[4] >> 51;
            h[4] &= MASK51;
            h[0] += c * 19;
        }
        // Conditional subtract p = 2^255 - 19
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;
        h[0] += 19 * q;
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        h[4] &= MASK51;

        let mut out = [0u8; 32];
        let v0 = h[0] | (h[1] << 51);
        let v1 = (h[1] >> 13) | (h[2] << 38);
        let v2 = (h[2] >> 26) | (h[3] << 25);
        let v3 = (h[3] >> 39) | (h[4] << 12);
        out[0..8].copy_from_slice(&v0.to_le_bytes());
        out[8..16].copy_from_slice(&v1.to_le_bytes());
        out[16..24].copy_from_slice(&v2.to_le_bytes());
        out[24..32].copy_from_slice(&v3.to_le_bytes());
        out
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        // Add 2*p to avoid underflow
        const P0: u64 = 0xFFFF_FFFF_FFFD_A; // 2 * (2^51 - 19)
        const P1: u64 = 0xFFFF_FFFF_FFFF_E; // 2 * (2^51 - 1)
        Self([
            self.0[0] + P0 - rhs.0[0],
            self.0[1] + P1 - rhs.0[1],
            self.0[2] + P1 - rhs.0[2],
            self.0[3] + P1 - rhs.0[3],
            self.0[4] + P1 - rhs.0[4],
        ])
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let a = self.0;
        let b = rhs.0;
        let b1_19 = (b[1] as u128) * 19;
        let b2_19 = (b[2] as u128) * 19;
        let b3_19 = (b[3] as u128) * 19;
        let b4_19 = (b[4] as u128) * 19;

        let mut c0 = (a[0] as u128) * (b[0] as u128)
            + (a[1] as u128) * b4_19
            + (a[2] as u128) * b3_19
            + (a[3] as u128) * b2_19
            + (a[4] as u128) * b1_19;
        let mut c1 = (a[0] as u128) * (b[1] as u128)
            + (a[1] as u128) * (b[0] as u128)
            + (a[2] as u128) * b4_19
            + (a[3] as u128) * b3_19
            + (a[4] as u128) * b2_19;
        let mut c2 = (a[0] as u128) * (b[2] as u128)
            + (a[1] as u128) * (b[1] as u128)
            + (a[2] as u128) * (b[0] as u128)
            + (a[3] as u128) * b4_19
            + (a[4] as u128) * b3_19;
        let mut c3 = (a[0] as u128) * (b[3] as u128)
            + (a[1] as u128) * (b[2] as u128)
            + (a[2] as u128) * (b[1] as u128)
            + (a[3] as u128) * (b[0] as u128)
            + (a[4] as u128) * b4_19;
        let mut c4 = (a[0] as u128) * (b[4] as u128)
            + (a[1] as u128) * (b[3] as u128)
            + (a[2] as u128) * (b[2] as u128)
            + (a[3] as u128) * (b[1] as u128)
            + (a[4] as u128) * (b[0] as u128);

        c1 += c0 >> 51;
        c0 &= MASK51 as u128;
        c2 += c1 >> 51;
        c1 &= MASK51 as u128;
        c3 += c2 >> 51;
        c2 &= MASK51 as u128;
        c4 += c3 >> 51;
        c3 &= MASK51 as u128;
        c0 += (c4 >> 51) * 19;
        c4 &= MASK51 as u128;
        c1 += c0 >> 51;
        c0 &= MASK51 as u128;

        Self([c0 as u64, c1 as u64, c2 as u64, c3 as u64, c4 as u64])
    }

    #[inline]
    fn sq(self) -> Self {
        self.mul(self)
    }

    fn mul_a24(self) -> Self {
        const A24: u128 = 121_665;
        let mut c0 = (self.0[0] as u128) * A24;
        let mut c1 = (self.0[1] as u128) * A24 + (c0 >> 51);
        c0 &= MASK51 as u128;
        let mut c2 = (self.0[2] as u128) * A24 + (c1 >> 51);
        c1 &= MASK51 as u128;
        let mut c3 = (self.0[3] as u128) * A24 + (c2 >> 51);
        c2 &= MASK51 as u128;
        let mut c4 = (self.0[4] as u128) * A24 + (c3 >> 51);
        c3 &= MASK51 as u128;
        c0 += (c4 >> 51) * 19;
        c4 &= MASK51 as u128;
        c1 += c0 >> 51;
        c0 &= MASK51 as u128;
        Self([c0 as u64, c1 as u64, c2 as u64, c3 as u64, c4 as u64])
    }

    fn inv(self) -> Self {
        let z = self;
        // Standard addition chain for z^(2^255 - 21)
        let z2 = z.sq();
        let z9 = z2.sq().sq().mul(z);
        let z11 = z9.mul(z2);
        let t0 = z11.sq().mul(z9); // 2^5 - 1
        let mut t1 = t0;
        for _ in 0..5 {
            t1 = t1.sq();
        }
        let z2_10_0 = t1.mul(t0); // 2^10 - 1
        let mut t2 = z2_10_0;
        for _ in 0..10 {
            t2 = t2.sq();
        }
        let z2_20_0 = t2.mul(z2_10_0); // 2^20 - 1
        let mut t3 = z2_20_0;
        for _ in 0..20 {
            t3 = t3.sq();
        }
        let z2_40_0 = t3.mul(z2_20_0); // 2^40 - 1
        let mut t4 = z2_40_0;
        for _ in 0..10 {
            t4 = t4.sq();
        }
        let z2_50_0 = t4.mul(z2_10_0); // 2^50 - 1
        let mut t5 = z2_50_0;
        for _ in 0..50 {
            t5 = t5.sq();
        }
        let z2_100_0 = t5.mul(z2_50_0); // 2^100 - 1
        let mut t6 = z2_100_0;
        for _ in 0..100 {
            t6 = t6.sq();
        }
        let z2_200_0 = t6.mul(z2_100_0); // 2^200 - 1
        let mut t7 = z2_200_0;
        for _ in 0..50 {
            t7 = t7.sq();
        }
        let z2_250_0 = t7.mul(z2_50_0); // 2^250 - 1
        let mut t8 = z2_250_0;
        for _ in 0..5 {
            t8 = t8.sq();
        }
        t8.mul(z11)
    }

    #[inline]
    fn cswap(swap: u64, a: &mut Self, b: &mut Self) {
        let mask = 0u64.wrapping_sub(swap);
        for i in 0..5 {
            let x = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= x;
            b.0[i] ^= x;
        }
    }
}

pub fn x25519(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let mut u = *u_bytes;
    u[31] &= 127;

    let x1 = Fe::from_bytes(&u);
    let mut x2 = Fe::ONE;
    let mut z2 = Fe::ZERO;
    let mut x3 = x1;
    let mut z3 = Fe::ONE;
    let mut swap = 0u64;

    for t in (0..255).rev() {
        let kt = ((k[t >> 3] >> (t & 7)) & 1) as u64;
        swap ^= kt;
        Fe::cswap(swap, &mut x2, &mut x3);
        Fe::cswap(swap, &mut z2, &mut z3);
        swap = kt;

        let a = x2.add(z2);
        let aa = a.sq();
        let b = x2.sub(z2);
        let bb = b.sq();
        let e = aa.sub(bb);
        let c = x3.add(z3);
        let d = x3.sub(z3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x3 = da.add(cb).sq();
        z3 = x1.mul(da.sub(cb).sq());
        x2 = aa.mul(bb);
        z2 = e.mul(aa.add(e.mul_a24()));
    }
    Fe::cswap(swap, &mut x2, &mut x3);
    Fe::cswap(swap, &mut z2, &mut z3);
    x2.mul(z2.inv()).to_bytes()
}

pub fn x25519_public(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

// ============================================================================
// Keccak-f[1600] (SHA3-256, SHA3-512, SHAKE128, SHAKE256)
// ============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const KECCAK_RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut bc = [0u64; 5];
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }
        let mut t = st[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let tmp = st[j];
            st[j] = t.rotate_left(KECCAK_RHO[i]);
            t = tmp;
        }
        for j in (0..25).step_by(5) {
            let mut row = [0u64; 5];
            row.copy_from_slice(&st[j..j + 5]);
            for i in 0..5 {
                st[j + i] ^= (!row[(i + 1) % 5]) & row[(i + 2) % 5];
            }
        }
        st[0] ^= rc;
    }
}

fn keccak_sponge(rate: usize, delim: u8, input: &[u8], out_len: usize) -> Vec<u8> {
    let mut st = [0u64; 25];
    let mut pos = 0usize;
    while pos + rate <= input.len() {
        for i in 0..(rate / 8) {
            let w = u64::from_le_bytes(input[pos + i * 8..pos + i * 8 + 8].try_into().unwrap());
            st[i] ^= w;
        }
        keccak_f1600(&mut st);
        pos += rate;
    }
    let mut block = [0u8; 200];
    let rem = input.len() - pos;
    block[..rem].copy_from_slice(&input[pos..]);
    block[rem] ^= delim;
    block[rate - 1] ^= 0x80;
    for i in 0..(rate / 8) {
        let w = u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        st[i] ^= w;
    }
    keccak_f1600(&mut st);

    let mut out = Vec::with_capacity(out_len);
    while out.len() < out_len {
        let mut bytes = [0u8; 200];
        for i in 0..(rate / 8) {
            bytes[i * 8..i * 8 + 8].copy_from_slice(&st[i].to_le_bytes());
        }
        let take = (out_len - out.len()).min(rate);
        out.extend_from_slice(&bytes[..take]);
        if out.len() < out_len {
            keccak_f1600(&mut st);
        }
    }
    out
}

fn sha3_256(data: &[u8]) -> [u8; 32] {
    keccak_sponge(136, 0x06, data, 32).try_into().unwrap()
}

fn sha3_512(data: &[u8]) -> [u8; 64] {
    keccak_sponge(72, 0x06, data, 64).try_into().unwrap()
}

fn shake128(data: &[u8], out_len: usize) -> Vec<u8> {
    keccak_sponge(168, 0x1F, data, out_len)
}

fn shake256(data: &[u8], out_len: usize) -> Vec<u8> {
    keccak_sponge(136, 0x1F, data, out_len)
}

// ============================================================================
// FIPS 203 ML-KEM-768 (k=3, eta1=2, eta2=2, du=10, dv=4, q=3329)
// ============================================================================

const Q: i32 = 3329;
const K: usize = 3;

const ZETAS: [i32; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296,
    2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289,
    331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319,
    1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17,
    2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703,
    1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584,
    2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804,
    1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

const ZETAS_BASEMUL: [i32; 128] = [
    17, -17, 2761, -2761, 583, -583, 2649, -2649, 1637, -1637, 723, -723, 2288, -2288, 1100,
    -1100, 1409, -1409, 2662, -2662, 3281, -3281, 233, -233, 756, -756, 2156, -2156, 3015, -3015,
    3050, -3050, 1703, -1703, 1651, -1651, 2789, -2789, 1789, -1789, 1847, -1847, 952, -952,
    1461, -1461, 2687, -2687, 939, -939, 2308, -2308, 2437, -2437, 2388, -2388, 733, -733, 2337,
    -2337, 268, -268, 641, -641, 1584, -1584, 2298, -2298, 2037, -2037, 3220, -3220, 375, -375,
    2549, -2549, 2090, -2090, 1645, -1645, 1063, -1063, 319, -319, 2773, -2773, 757, -757, 2099,
    -2099, 561, -561, 2466, -2466, 2594, -2594, 2804, -2804, 1092, -1092, 403, -403, 1026, -1026,
    1143, -1143, 2150, -2150, 2775, -2775, 886, -886, 1722, -1722, 1212, -1212, 1874, -1874,
    1029, -1029, 2110, -2110, 2935, -2935, 885, -885, 2154, -2154,
];

type Poly = [i32; 256];

#[inline]
fn mod_q(x: i32) -> i32 {
    let r = x % Q;
    if r < 0 { r + Q } else { r }
}

fn ntt(mut f: Poly) -> Poly {
    let mut k = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < 256 {
            let zeta = ZETAS[k];
            k += 1;
            for j in start..start + len {
                let t = mod_q(zeta * f[j + len]);
                f[j + len] = mod_q(f[j] - t);
                f[j] = mod_q(f[j] + t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    f
}

fn inv_ntt(mut f: Poly) -> Poly {
    let mut k = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < 256 {
            let zeta = ZETAS[k];
            k -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = mod_q(t + f[j + len]);
                f[j + len] = mod_q(zeta * (f[j + len] - t));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coeff in &mut f {
        *coeff = mod_q(*coeff * 3303); // 128^-1 mod 3329 = 3303
    }
    f
}

fn mul_ntts(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; 256];
    for i in 0..128 {
        let gamma = ZETAS_BASEMUL[i];
        let a0 = a[2 * i];
        let a1 = a[2 * i + 1];
        let b0 = b[2 * i];
        let b1 = b[2 * i + 1];
        out[2 * i] = mod_q(a0 * b0 + mod_q(a1 * b1) * gamma);
        out[2 * i + 1] = mod_q(a0 * b1 + a1 * b0);
    }
    out
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; 256];
    for i in 0..256 {
        out[i] = mod_q(a[i] + b[i]);
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; 256];
    for i in 0..256 {
        out[i] = mod_q(a[i] - b[i]);
    }
    out
}

fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Poly {
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    seed[32] = j;
    seed[33] = i;
    let stream = shake128(&seed, 840);
    let mut a = [0i32; 256];
    let mut idx = 0usize;
    let mut pos = 0usize;
    while idx < 256 {
        let d1 = (stream[pos] as i32) | (((stream[pos + 1] & 0x0F) as i32) << 8);
        let d2 = ((stream[pos + 1] >> 4) as i32) | ((stream[pos + 2] as i32) << 4);
        pos += 3;
        if d1 < Q {
            a[idx] = d1;
            idx += 1;
        }
        if d2 < Q && idx < 256 {
            a[idx] = d2;
            idx += 1;
        }
    }
    a
}

/// SamplePolyCBD_2 (eta = 2)
fn sample_cbd2(sigma: &[u8; 32], n: u8) -> Poly {
    let mut seed = [0u8; 33];
    seed[..32].copy_from_slice(sigma);
    seed[32] = n;
    let b = shake256(&seed, 128);
    let mut f = [0i32; 256];
    for i in 0..256 {
        let bit_idx = 4 * i;
        let bit = |k: usize| -> i32 { ((b[(bit_idx + k) / 8] >> ((bit_idx + k) % 8)) & 1) as i32 };
        let x = bit(0) + bit(1);
        let y = bit(2) + bit(3);
        f[i] = mod_q(x - y);
    }
    f
}

fn compress(x: i32, d: u32) -> u32 {
    let num = ((x as u64) << d) + (Q as u64 / 2);
    ((num / (Q as u64)) & ((1u64 << d) - 1)) as u32
}

fn decompress(y: u32, d: u32) -> i32 {
    let num = (y as u64) * (Q as u64) + (1u64 << (d - 1));
    (num >> d) as i32
}

fn byte_encode(f: &Poly, d: u32) -> Vec<u8> {
    let mut out = vec![0u8; 32 * d as usize];
    let mut bit_pos = 0usize;
    for &coeff in f {
        let mut val = if d == 12 {
            mod_q(coeff) as u32
        } else {
            compress(coeff, d)
        };
        for _ in 0..d {
            if (val & 1) != 0 {
                out[bit_pos / 8] |= 1u8 << (bit_pos % 8);
            }
            val >>= 1;
            bit_pos += 1;
        }
    }
    out
}

fn byte_decode(b: &[u8], d: u32) -> Poly {
    let mut f = [0i32; 256];
    let mut bit_pos = 0usize;
    for coeff in &mut f {
        let mut val = 0u32;
        for k in 0..d {
            let bit = ((b[bit_pos / 8] >> (bit_pos % 8)) & 1) as u32;
            val |= bit << k;
            bit_pos += 1;
        }
        *coeff = if d == 12 {
            mod_q(val as i32)
        } else {
            decompress(val, d)
        };
    }
    f
}

fn kpke_keygen(d_seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let mut g_in = [0u8; 33];
    g_in[..32].copy_from_slice(d_seed);
    g_in[32] = K as u8;
    let g = sha3_512(&g_in);
    let rho: [u8; 32] = g[..32].try_into().unwrap();
    let sigma: [u8; 32] = g[32..].try_into().unwrap();

    let mut a_hat = [[[0i32; 256]; K]; K];
    for i in 0..K {
        for j in 0..K {
            a_hat[i][j] = sample_ntt(&rho, j as u8, i as u8);
        }
    }
    let mut s_hat = [[0i32; 256]; K];
    let mut e_hat = [[0i32; 256]; K];
    for i in 0..K {
        s_hat[i] = ntt(sample_cbd2(&sigma, i as u8));
        e_hat[i] = ntt(sample_cbd2(&sigma, (K + i) as u8));
    }
    let mut t_hat = [[0i32; 256]; K];
    for i in 0..K {
        let mut acc = e_hat[i];
        for j in 0..K {
            acc = poly_add(&acc, &mul_ntts(&a_hat[i][j], &s_hat[j]));
        }
        t_hat[i] = acc;
    }

    let mut ek = Vec::with_capacity(384 * K + 32);
    let mut dk = Vec::with_capacity(384 * K);
    for i in 0..K {
        ek.extend_from_slice(&byte_encode(&t_hat[i], 12));
        dk.extend_from_slice(&byte_encode(&s_hat[i], 12));
    }
    ek.extend_from_slice(&rho);
    (ek, dk)
}

fn kpke_encrypt(ek: &[u8], m: &[u8; 32], r_seed: &[u8; 32]) -> Vec<u8> {
    let mut t_hat = [[0i32; 256]; K];
    for i in 0..K {
        t_hat[i] = byte_decode(&ek[i * 384..(i + 1) * 384], 12);
    }
    let rho: [u8; 32] = ek[384 * K..384 * K + 32].try_into().unwrap();

    let mut a_hat = [[[0i32; 256]; K]; K];
    for i in 0..K {
        for j in 0..K {
            a_hat[i][j] = sample_ntt(&rho, j as u8, i as u8);
        }
    }

    let mut y_hat = [[0i32; 256]; K];
    let mut e1 = [[0i32; 256]; K];
    for i in 0..K {
        y_hat[i] = ntt(sample_cbd2(r_seed, i as u8));
        e1[i] = sample_cbd2(r_seed, (K + i) as u8);
    }
    let e2 = sample_cbd2(r_seed, (2 * K) as u8);

    let mut u = [[0i32; 256]; K];
    for i in 0..K {
        let mut acc = [0i32; 256];
        for j in 0..K {
            acc = poly_add(&acc, &mul_ntts(&a_hat[j][i], &y_hat[j]));
        }
        u[i] = poly_add(&inv_ntt(acc), &e1[i]);
    }

    let mut v_ntt = [0i32; 256];
    for i in 0..K {
        v_ntt = poly_add(&v_ntt, &mul_ntts(&t_hat[i], &y_hat[i]));
    }
    let mu = byte_decode(m, 1);
    let v = poly_add(&poly_add(&inv_ntt(v_ntt), &e2), &mu);

    let mut ct = Vec::with_capacity(320 * K + 128);
    for i in 0..K {
        ct.extend_from_slice(&byte_encode(&u[i], 10));
    }
    ct.extend_from_slice(&byte_encode(&v, 4));
    ct
}

fn kpke_decrypt(dk: &[u8], ct: &[u8]) -> [u8; 32] {
    let mut u = [[0i32; 256]; K];
    for i in 0..K {
        u[i] = byte_decode(&ct[i * 320..(i + 1) * 320], 10);
    }
    let v = byte_decode(&ct[320 * K..320 * K + 128], 4);
    let mut s_hat = [[0i32; 256]; K];
    for i in 0..K {
        s_hat[i] = byte_decode(&dk[i * 384..(i + 1) * 384], 12);
    }
    let mut acc = [0i32; 256];
    for i in 0..K {
        acc = poly_add(&acc, &mul_ntts(&s_hat[i], &ntt(u[i])));
    }
    let w = poly_sub(&v, &inv_ntt(acc));
    byte_encode(&w, 1).try_into().unwrap()
}

pub fn mlkem768_public_from_seed(seed64: &[u8; 64]) -> Vec<u8> {
    let d: [u8; 32] = seed64[..32].try_into().unwrap();
    let (ek, _dk) = kpke_keygen(&d);
    ek
}

pub fn mlkem768_encaps(ek: &[u8], m32: &[u8; 32]) -> Result<([u8; 32], Vec<u8>), String> {
    if ek.len() != 1184 {
        return Err("invalid ML-KEM-768 public key length".to_string());
    }
    let h_ek = sha3_256(ek);
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(m32);
    g_in[32..].copy_from_slice(&h_ek);
    let g = sha3_512(&g_in);
    let ss: [u8; 32] = g[..32].try_into().unwrap();
    let r: [u8; 32] = g[32..].try_into().unwrap();
    let ct = kpke_encrypt(ek, m32, &r);
    Ok((ss, ct))
}

pub fn mlkem768_decaps(seed64: &[u8; 64], ct: &[u8]) -> Result<[u8; 32], String> {
    if ct.len() != 1088 {
        return Err("invalid ML-KEM-768 ciphertext length".to_string());
    }
    let d: [u8; 32] = seed64[..32].try_into().unwrap();
    let z: [u8; 32] = seed64[32..64].try_into().unwrap();
    let (ek, dk) = kpke_keygen(&d);
    let h_ek = sha3_256(&ek);

    let m_prime = kpke_decrypt(&dk, ct);
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(&m_prime);
    g_in[32..].copy_from_slice(&h_ek);
    let g = sha3_512(&g_in);
    let k_prime: [u8; 32] = g[..32].try_into().unwrap();
    let r_prime: [u8; 32] = g[32..].try_into().unwrap();

    let mut j_in = Vec::with_capacity(32 + ct.len());
    j_in.extend_from_slice(&z);
    j_in.extend_from_slice(ct);
    let k_bar: [u8; 32] = shake256(&j_in, 32).try_into().unwrap();

    let ct_prime = kpke_encrypt(&ek, &m_prime, &r_prime);
    // Constant-time select between k_prime and k_bar
    let mut diff = 0u8;
    for (a, b) in ct.iter().zip(ct_prime.iter()) {
        diff |= a ^ b;
    }
    let mask = if diff == 0 { 0xFFu8 } else { 0x00u8 };
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (k_prime[i] & mask) | (k_bar[i] & !mask);
    }
    Ok(out)
}

// ============================================================================
// ChaCha20 keystream (RFC 7539, compatible with OpenSSL EVP_chacha20)
// ============================================================================

pub struct ChaCha20Stream {
    state: [u32; 16],
    buf: [u8; 64],
    pos: usize,
}

impl ChaCha20Stream {
    pub fn new(key: &[u8; 32], nonce12: &[u8; 12], counter: u32) -> Self {
        let mut state = [0u32; 16];
        state[0] = 0x6170_7865;
        state[1] = 0x3320_646e;
        state[2] = 0x7962_2d32;
        state[3] = 0x6b20_6574;
        for i in 0..8 {
            state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
        }
        state[12] = counter;
        for i in 0..3 {
            state[13 + i] = u32::from_le_bytes(nonce12[i * 4..i * 4 + 4].try_into().unwrap());
        }
        Self {
            state,
            buf: [0u8; 64],
            pos: 64,
        }
    }

    fn refill(&mut self) {
        let mut x = self.state;
        #[inline]
        fn qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
            x[a] = x[a].wrapping_add(x[b]);
            x[d] = (x[d] ^ x[a]).rotate_left(16);
            x[c] = x[c].wrapping_add(x[d]);
            x[b] = (x[b] ^ x[c]).rotate_left(12);
            x[a] = x[a].wrapping_add(x[b]);
            x[d] = (x[d] ^ x[a]).rotate_left(8);
            x[c] = x[c].wrapping_add(x[d]);
            x[b] = (x[b] ^ x[c]).rotate_left(7);
        }
        for _ in 0..10 {
            qr(&mut x, 0, 4, 8, 12);
            qr(&mut x, 1, 5, 9, 13);
            qr(&mut x, 2, 6, 10, 14);
            qr(&mut x, 3, 7, 11, 15);
            qr(&mut x, 0, 5, 10, 15);
            qr(&mut x, 1, 6, 11, 12);
            qr(&mut x, 2, 7, 8, 13);
            qr(&mut x, 3, 4, 9, 14);
        }
        for i in 0..16 {
            let w = x[i].wrapping_add(self.state[i]);
            self.buf[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        self.state[12] = self.state[12].wrapping_add(1);
        self.pos = 0;
    }

    pub fn next_u64_be(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        for b in &mut bytes {
            if self.pos >= 64 {
                self.refill();
            }
            *b = self.buf[self.pos];
            self.pos += 1;
        }
        u64::from_be_bytes(bytes)
    }
}
