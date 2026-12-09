use super::Zeroize;
use super::bigint::BigUint;
use super::p384::parse_der_ecdsa_sig;

const P_U64: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

const B_BE: [u8; 32] = [
    0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc,
    0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b,
];

const N_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

const GX_BE: [u8; 32] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
];

const GY_BE: [u8; 32] = [
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fe([u64; 4]);

impl Zeroize for Fe {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Fe {
    const ZERO: Self = Self([0; 4]);
    const ONE: Self = Self([1, 0, 0, 0]);

    fn from_be_bytes(b: &[u8; 32]) -> Option<Self> {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let off = (3 - i) * 8;
            *limb = u64::from_be_bytes([
                b[off],
                b[off + 1],
                b[off + 2],
                b[off + 3],
                b[off + 4],
                b[off + 5],
                b[off + 6],
                b[off + 7],
            ]);
        }
        let fe = Self(limbs);
        let (_, borrow) = sub_raw(&fe.0, &P_U64);
        if borrow == 0 {
            return None;
        }
        Some(fe)
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, &limb) in self.0.iter().enumerate() {
            let off = (3 - i) * 8;
            out[off..off + 8].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    #[inline]
    fn is_zero_ct(self) -> u32 {
        let acc = self.0[0] | self.0[1] | self.0[2] | self.0[3];
        (((acc | acc.wrapping_neg()) >> 63) ^ 1) as u32
    }

    #[inline]
    fn cmov(&mut self, other: &Self, cond: u32) {
        let mask = 0u64.wrapping_sub((cond & 1) as u64);
        for i in 0..4 {
            self.0[i] ^= mask & (self.0[i] ^ other.0[i]);
        }
    }

    #[inline]
    fn cswap(&mut self, other: &mut Self, cond: u32) {
        let mask = 0u64.wrapping_sub((cond & 1) as u64);
        for i in 0..4 {
            let diff = mask & (self.0[i] ^ other.0[i]);
            self.0[i] ^= diff;
            other.0[i] ^= diff;
        }
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        let (sum, carry) = add_raw(&self.0, &rhs.0);
        let (reduced, borrow) = sub_raw(&sum, &P_U64);
        // If carry == 1 or borrow == 0, use `reduced`
        let use_reduced = (carry | (borrow ^ 1)) as u32;
        let mut out = Self(sum);
        out.cmov(&Self(reduced), use_reduced);
        out
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        let (diff, borrow) = sub_raw(&self.0, &rhs.0);
        let (added, _) = add_raw(&diff, &P_U64);
        let mut out = Self(diff);
        out.cmov(&Self(added), borrow as u32);
        out
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let mut prod = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let v = (self.0[i] as u128) * (rhs.0[j] as u128)
                    + (prod[i + j] as u128)
                    + carry;
                prod[i + j] = v as u64;
                carry = v >> 64;
            }
            prod[i + 4] = carry as u64;
        }
        Self::reduce_wide(&prod)
    }

    #[inline]
    fn sq(self) -> Self {
        let a = &self.0;
        let mut prod = [0u64; 8];
        // Off-diagonal pairs (i < j)
        for i in 0..3 {
            let mut carry = 0u128;
            for j in (i + 1)..4 {
                let v = (a[i] as u128) * (a[j] as u128) + (prod[i + j] as u128) + carry;
                prod[i + j] = v as u64;
                carry = v >> 64;
            }
            prod[i + 4] = carry as u64;
        }
        // Double off-diagonal terms (2 * sum_{i<j} a_i a_j < 2^512, so no overflow out of prod[7])
        let mut dbl_carry = 0u64;
        for w in &mut prod {
            let next_carry = *w >> 63;
            *w = (*w << 1) | dbl_carry;
            dbl_carry = next_carry;
        }
        debug_assert_eq!(dbl_carry, 0);
        // Add diagonal squares a[i]^2
        let mut carry = 0u64;
        for i in 0..4 {
            let lo = (prod[2 * i] as u128)
                + (a[i] as u128) * (a[i] as u128)
                + (carry as u128);
            prod[2 * i] = lo as u64;
            let hi = (prod[2 * i + 1] as u128) + (lo >> 64);
            prod[2 * i + 1] = hi as u64;
            carry = (hi >> 64) as u64;
        }
        debug_assert_eq!(carry, 0);
        Self::reduce_wide(&prod)
    }

    #[inline]
    fn reduce_wide(prod: &[u64; 8]) -> Self {
        let mut c = [0i64; 16];
        for (i, &w) in prod.iter().enumerate() {
            c[2 * i] = (w & 0xffff_ffff) as i64;
            c[2 * i + 1] = (w >> 32) as i64;
        }

        // NIST FIPS 186-4 §D.2.3 fast reduction mod P-256
        let mut acc = [0i64; 8];
        acc[0] = c[0] + c[8] + c[9] - c[11] - c[12] - c[13] - c[14];
        acc[1] = c[1] + c[9] + c[10] - c[12] - c[13] - c[14] - c[15];
        acc[2] = c[2] + c[10] + c[11] - c[13] - c[14] - c[15];
        acc[3] = c[3] + 2 * (c[11] + c[12]) + c[13] - c[15] - c[8] - c[9];
        acc[4] = c[4] + 2 * (c[12] + c[13]) + c[14] - c[9] - c[10];
        acc[5] = c[5] + 2 * (c[13] + c[14]) + c[15] - c[10] - c[11];
        acc[6] = c[6] + 2 * (c[14] + c[15]) + c[13] + c[14] - c[8] - c[9];
        acc[7] = c[7] + 2 * c[15] + c[15] + c[8] - c[10] - c[11] - c[12] - c[13];

        // Propagate signed carries (branchless, constant-time)
        let mut carry = 0i64;
        for w in &mut acc {
            let v = *w + carry;
            *w = v & 0xffff_ffff;
            carry = v >> 32;
        }
        // Fold top carry `k` using 2^256 ≡ 2^224 - 2^192 - 2^96 + 1 (mod p), branchless
        for _ in 0..2 {
            let k = carry;
            acc[0] += k;
            acc[3] -= k;
            acc[6] -= k;
            acc[7] += k;
            carry = 0;
            for w in &mut acc {
                let v = *w + carry;
                *w = v & 0xffff_ffff;
                carry = v >> 32;
            }
        }
        let mut res = Self([
            (acc[0] as u64) | ((acc[1] as u64) << 32),
            (acc[2] as u64) | ((acc[3] as u64) << 32),
            (acc[4] as u64) | ((acc[5] as u64) << 32),
            (acc[6] as u64) | ((acc[7] as u64) << 32),
        ]);
        // Final constant-time reduction: if carry < 0 add p; if carry > 0 or res >= p sub p
        for _ in 0..2 {
            let neg_mask = ((carry >> 63) & 1) as u32;
            let (added, add_carry) = add_raw(&res.0, &P_U64);
            res.cmov(&Self(added), neg_mask);
            carry += ((neg_mask as u64) & add_carry) as i64;
        }

        for _ in 0..3 {
            let (subbed, borrow) = sub_raw(&res.0, &P_U64);
            let pos_mask = (((-carry) >> 63) & 1) as u32;
            let need_sub = pos_mask | ((borrow ^ 1) as u32);
            res.cmov(&Self(subbed), need_sub);
            carry -= (borrow & (need_sub as u64)) as i64;
        }
        res
    }

    /// Fermat inversion x^(p-2) mod p (constant-time).
    fn inv(self) -> Self {
        let mut res = Self::ONE;
        let mut base = self;
        // p - 2 in little-endian u64
        let exp: [u64; 4] = [
            0xffff_ffff_ffff_fffd,
            0x0000_0000_ffff_ffff,
            0x0000_0000_0000_0000,
            0xffff_ffff_0000_0001,
        ];
        for (wi, &word) in exp.iter().enumerate() {
            for bit in 0..64 {
                let prod = res.mul(base);
                res.cmov(&prod, ((word >> bit) & 1) as u32);
                if !(wi == 3 && bit == 63) {
                    base = base.sq();
                }
            }
        }
        res
    }
}

#[inline]
fn add_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = s as u64;
        carry = s >> 64;
    }
    (out, carry as u64)
}

#[inline]
fn sub_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u128;
    for i in 0..4 {
        let diff = (a[i] as u128)
            .wrapping_sub(b[i] as u128)
            .wrapping_sub(borrow);
        out[i] = diff as u64;
        borrow = (diff >> 127) & 1;
    }
    (out, borrow as u64)
}

#[derive(Clone, Copy)]
struct JacobianPoint {
    x: Fe,
    y: Fe,
    z: Fe,
}

impl Zeroize for JacobianPoint {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

impl JacobianPoint {
    const INFINITY: Self = Self {
        x: Fe::ONE,
        y: Fe::ONE,
        z: Fe::ZERO,
    };

    fn cswap(&mut self, other: &mut Self, cond: u32) {
        self.x.cswap(&mut other.x, cond);
        self.y.cswap(&mut other.y, cond);
        self.z.cswap(&mut other.z, cond);
    }

    fn cmov(&mut self, other: &Self, cond: u32) {
        self.x.cmov(&other.x, cond);
        self.y.cmov(&other.y, cond);
        self.z.cmov(&other.z, cond);
    }

    fn double(&self) -> Self {
        // Point doubling for a = -3 in Jacobian coordinates (hyperelliptic.org)
        let delta = self.z.sq();
        let gamma = self.y.sq();
        let beta = self.x.mul(gamma);
        let alpha = {
            let t1 = self.x.sub(delta);
            let t2 = self.x.add(delta);
            let p = t1.mul(t2);
            p.add(p).add(p) // 3 * (X - Z^2) * (X + Z^2)
        };
        let b2 = beta.add(beta);
        let b4 = b2.add(b2);
        let b8 = b4.add(b4);
        let x3 = alpha.sq().sub(b8);
        let z3 = self.y.add(self.z).sq().sub(gamma).sub(delta);
        let eight_gamma2 = {
            let g2 = gamma.sq();
            let two_g2 = g2.add(g2);
            let four_g2 = two_g2.add(two_g2);
            four_g2.add(four_g2)
        };
        let y3 = alpha.mul(b4.sub(x3)).sub(eight_gamma2);

        let mut out = Self {
            x: x3,
            y: y3,
            z: z3,
        };
        let is_inf = self.z.is_zero_ct();
        out.cmov(&Self::INFINITY, is_inf);
        out
    }

    /// Constant-time Jacobian addition taking a precomputed `2 * self` (`dbl`).
    fn add_ct_with_dbl(&self, other: &Self, dbl: &Self) -> Self {
        let z1z1 = self.z.sq();
        let z2z2 = other.z.sq();
        let u1 = self.x.mul(z2z2);
        let u2 = other.x.mul(z1z1);
        let s1 = self.y.mul(other.z).mul(z2z2);
        let s2 = other.y.mul(self.z).mul(z1z1);

        let h = u2.sub(u1);
        let r = s2.sub(s1);

        let hh = h.sq();
        let hhh = hh.mul(h);
        let v = u1.mul(hh);

        let x3 = r.sq().sub(hhh).sub(v.add(v));
        let y3 = r.mul(v.sub(x3)).sub(s1.mul(hhh));
        let z3 = self.z.mul(other.z).mul(h);

        let mut out = Self {
            x: x3,
            y: y3,
            z: z3,
        };
        let self_inf = self.z.is_zero_ct();
        let other_inf = other.z.is_zero_ct();
        let h_zero = h.is_zero_ct();
        let r_zero = r.is_zero_ct();

        // If P == Q (h == 0 && r == 0 && neither inf), use doubled point
        let same = h_zero & r_zero & (self_inf ^ 1) & (other_inf ^ 1);
        out.cmov(dbl, same);
        // If P == -Q (h == 0 && r != 0 && neither inf), infinity
        let neg = h_zero & (r_zero ^ 1) & (self_inf ^ 1) & (other_inf ^ 1);
        out.cmov(&Self::INFINITY, neg);
        out.cmov(other, self_inf);
        out.cmov(self, other_inf);
        out
    }

    /// Variable-time Jacobian addition for public inputs (ECDSA verification).
    fn add_public(&self, other: &Self) -> Self {
        if self.z == Fe::ZERO {
            return *other;
        }
        if other.z == Fe::ZERO {
            return *self;
        }
        let z1z1 = self.z.sq();
        let z2z2 = other.z.sq();
        let u1 = self.x.mul(z2z2);
        let u2 = other.x.mul(z1z1);
        let s1 = self.y.mul(other.z).mul(z2z2);
        let s2 = other.y.mul(self.z).mul(z1z1);

        let h = u2.sub(u1);
        let r = s2.sub(s1);
        if h == Fe::ZERO {
            if r == Fe::ZERO {
                return self.double();
            }
            return Self::INFINITY;
        }
        let hh = h.sq();
        let hhh = hh.mul(h);
        let v = u1.mul(hh);
        let x3 = r.sq().sub(hhh).sub(v.add(v));
        let y3 = r.mul(v.sub(x3)).sub(s1.mul(hhh));
        let z3 = self.z.mul(other.z).mul(h);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Variable-time mixed Jacobian + affine (`z2 == 1`) addition for public inputs.
    fn add_affine(&self, ax: Fe, ay: Fe) -> Self {
        if self.z == Fe::ZERO {
            return Self {
                x: ax,
                y: ay,
                z: Fe::ONE,
            };
        }
        let z1z1 = self.z.sq();
        let u2 = ax.mul(z1z1);
        let s2 = ay.mul(self.z).mul(z1z1);

        let h = u2.sub(self.x);
        let r = s2.sub(self.y);
        if h == Fe::ZERO {
            if r == Fe::ZERO {
                return self.double();
            }
            return Self::INFINITY;
        }
        let hh = h.sq();
        let hhh = hh.mul(h);
        let v = self.x.mul(hh);
        let x3 = r.sq().sub(hhh).sub(v.add(v));
        let y3 = r.mul(v.sub(x3)).sub(self.y.mul(hhh));
        let z3 = self.z.mul(h);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }
}

fn parse_uncompressed_point(bytes: &[u8]) -> Option<(Fe, Fe)> {
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return None;
    }
    let x = Fe::from_be_bytes(bytes[1..33].try_into().ok()?)?;
    let y = Fe::from_be_bytes(bytes[33..65].try_into().ok()?)?;
    // Verify y^2 == x^3 - 3x + b (mod p)
    let b = Fe::from_be_bytes(&B_BE)?;
    let lhs = y.sq();
    let x3 = x.sq().mul(x);
    let three_x = x.add(x).add(x);
    let rhs = x3.sub(three_x).add(b);
    if lhs != rhs {
        return None;
    }
    Some((x, y))
}

fn scalar_mul_ct(scalar: &[u8; 32], x: Fe, y: Fe) -> JacobianPoint {
    let base = JacobianPoint { x, y, z: Fe::ONE };
    let mut r0 = JacobianPoint::INFINITY;
    let mut r1 = base;
    let mut prev = 0u32;
    for byte in scalar {
        for bit in (0..8).rev() {
            let b = ((*byte >> bit) & 1) as u32;
            let swap = b ^ prev;
            r0.cswap(&mut r1, swap);
            prev = b;
            // After cswap: always compute r1 = r0 + r1; r0 = 2*r0
            let dbl = r0.double();
            r1 = r0.add_ct_with_dbl(&r1, &dbl);
            r0 = dbl;
        }
    }
    r0.cswap(&mut r1, prev);
    r0
}

fn scalar_mul_shamir(
    u1: &[u8; 32],
    gx: Fe,
    gy: Fe,
    u2: &[u8; 32],
    qx: Fe,
    qy: Fe,
) -> JacobianPoint {
    let g = JacobianPoint {
        x: gx,
        y: gy,
        z: Fe::ONE,
    };
    let g_plus_q = g.add_affine(qx, qy);
    let mut acc = JacobianPoint::INFINITY;
    for byte_idx in 0..32 {
        let b1 = u1[byte_idx];
        let b2 = u2[byte_idx];
        for bit in (0..8).rev() {
            if acc.z != Fe::ZERO {
                acc = acc.double();
            }
            match (((b1 >> bit) & 1) != 0, ((b2 >> bit) & 1) != 0) {
                (true, true) => acc = acc.add_public(&g_plus_q),
                (true, false) => acc = acc.add_affine(gx, gy),
                (false, true) => acc = acc.add_affine(qx, qy),
                (false, false) => {}
            }
        }
    }
    acc
}

/// Compute P-256 public key (uncompressed 65 bytes: `0x04 || x || y`) from 32-byte scalar.
pub fn p256_public_key(scalar: &[u8; 32]) -> Option<[u8; 65]> {
    let n = BigUint::from_be_bytes(&N_BE);
    let s = BigUint::from_be_bytes(scalar);
    if s.is_zero() || s.cmp_val(&n) != std::cmp::Ordering::Less {
        return None;
    }
    let gx = Fe::from_be_bytes(&GX_BE)?;
    let gy = Fe::from_be_bytes(&GY_BE)?;
    let res = scalar_mul_ct(scalar, gx, gy);
    if res.z.is_zero_ct() == 1 {
        return None;
    }
    let z_inv = res.z.inv();
    let z_inv2 = z_inv.sq();
    let z_inv3 = z_inv2.mul(z_inv);
    let ax = res.x.mul(z_inv2).to_be_bytes();
    let ay = res.y.mul(z_inv3).to_be_bytes();
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(&ax);
    out[33..65].copy_from_slice(&ay);
    Some(out)
}

/// Constant-time P-256 ECDH: returns 32-byte x-coordinate shared secret.
pub fn p256_ecdh(scalar: &[u8; 32], peer_uncompressed: &[u8]) -> Option<[u8; 32]> {
    let n = BigUint::from_be_bytes(&N_BE);
    let s = BigUint::from_be_bytes(scalar);
    if s.is_zero() || s.cmp_val(&n) != std::cmp::Ordering::Less {
        return None;
    }
    let (px, py) = parse_uncompressed_point(peer_uncompressed)?;
    let mut res = scalar_mul_ct(scalar, px, py);
    if res.z.is_zero_ct() == 1 {
        res.zeroize();
        return None;
    }
    let z_inv = res.z.inv();
    let z_inv2 = z_inv.sq();
    let ss = res.x.mul(z_inv2).to_be_bytes();
    res.zeroize();
    Some(ss)
}

/// Verify an ECDSA P-256 signature (DER-encoded `r, s`) over a digest.
pub fn ecdsa_p256_verify_der(pubkey_uncompressed: &[u8], digest: &[u8], der_sig: &[u8]) -> bool {
    let Some((r_bytes, s_bytes)) = parse_der_ecdsa_sig(der_sig) else {
        return false;
    };
    ecdsa_p256_verify_rs(pubkey_uncompressed, digest, r_bytes, s_bytes)
}

pub fn ecdsa_p256_verify_rs(
    pubkey_uncompressed: &[u8],
    digest: &[u8],
    r_bytes: &[u8],
    s_bytes: &[u8],
) -> bool {
    let Some((qx, qy)) = parse_uncompressed_point(pubkey_uncompressed) else {
        return false;
    };
    let n = BigUint::from_be_bytes(&N_BE);
    let r = BigUint::from_be_bytes(r_bytes);
    let s = BigUint::from_be_bytes(s_bytes);
    if r.is_zero()
        || s.is_zero()
        || r.cmp_val(&n) != std::cmp::Ordering::Less
        || s.cmp_val(&n) != std::cmp::Ordering::Less
    {
        return false;
    }
    let z_slice = if digest.len() > 32 {
        &digest[..32]
    } else {
        digest
    };
    let z = BigUint::from_be_bytes(z_slice).rem(&n);
    let Some(s_inv) = s.mod_inv_prime(&n) else {
        return false;
    };
    let u1 = z.mod_mul(&s_inv, &n).to_be_bytes_padded(32);
    let u2 = r.mod_mul(&s_inv, &n).to_be_bytes_padded(32);

    let gx = Fe::from_be_bytes(&GX_BE).unwrap();
    let gy = Fe::from_be_bytes(&GY_BE).unwrap();

    let sum = scalar_mul_shamir(
        &u1.try_into().unwrap(),
        gx,
        gy,
        &u2.try_into().unwrap(),
        qx,
        qy,
    );
    if sum.z.is_zero_ct() == 1 {
        return false;
    }
    let z_inv = sum.z.inv();
    let rx_bytes = sum.x.mul(z_inv.sq()).to_be_bytes();
    let rx = BigUint::from_be_bytes(&rx_bytes).rem(&n);
    rx == r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::crypto::{encode_hex, sha256_bytes};

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn p256_ecdh_and_validation() {
        let d_a: [u8; 32] = hex_to_bytes("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433")
            .try_into()
            .unwrap();
        let d_b: [u8; 32] = hex_to_bytes("c6ef9c5d78ae012a011164acb377ce20c64f2c9043c16c94dc9f1e9c28791846")
            .try_into()
            .unwrap();
        let pub_a = p256_public_key(&d_a).unwrap();
        let pub_b = p256_public_key(&d_b).unwrap();

        let ss_a = p256_ecdh(&d_a, &pub_b).unwrap();
        let ss_b = p256_ecdh(&d_b, &pub_a).unwrap();
        assert_eq!(ss_a, ss_b);

        // RFC 5903 / NIST CAVP check for pub_a:
        assert_eq!(
            encode_hex(&pub_a[1..33]),
            "dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180"
        );
        assert_eq!(
            encode_hex(&pub_a[33..65]),
            "5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3"
        );

        // Invalid point (not on curve) must be rejected
        let mut bad_pub = pub_b;
        bad_pub[1] ^= 1;
        assert!(p256_ecdh(&d_a, &bad_pub).is_none());

        // Point at infinity / wrong prefix
        assert!(p256_ecdh(&d_a, &[0u8; 65]).is_none());
    }

    #[test]
    fn p256_ecdsa_cavp_and_wycheproof_rejections() {
        // RFC 6979 / NIST P-256 test vector
        let qx = hex_to_bytes("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6");
        let qy = hex_to_bytes("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
        let mut pubkey = vec![0x04];
        pubkey.extend_from_slice(&qx);
        pubkey.extend_from_slice(&qy);

        let msg = b"sample";
        let digest = sha256_bytes(msg);
        let r = hex_to_bytes("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
        let s = hex_to_bytes("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
        assert!(ecdsa_p256_verify_rs(&pubkey, &digest, &r, &s));

        // Mutated digest fails
        let mut bad_digest = digest;
        bad_digest[0] ^= 1;
        assert!(!ecdsa_p256_verify_rs(&pubkey, &bad_digest, &r, &s));

        // r = 0 or s = 0 fails
        assert!(!ecdsa_p256_verify_rs(&pubkey, &digest, &[0u8; 32], &s));
        assert!(!ecdsa_p256_verify_rs(&pubkey, &digest, &r, &[0u8; 32]));

        // r >= n fails
        assert!(!ecdsa_p256_verify_rs(&pubkey, &digest, &N_BE, &s));
    }

    #[test]
    fn p256_scalar_mul_edge_cases() {
        let gx = Fe::from_be_bytes(&GX_BE).unwrap();
        let gy = Fe::from_be_bytes(&GY_BE).unwrap();
        let to_affine = |pt: JacobianPoint| {
            let z_inv = pt.z.inv();
            let z_inv2 = z_inv.sq();
            let z_inv3 = z_inv2.mul(z_inv);
            (pt.x.mul(z_inv2).to_be_bytes(), pt.y.mul(z_inv3).to_be_bytes())
        };

        let mut s1 = [0u8; 32];
        s1[31] = 1;
        assert_eq!(to_affine(scalar_mul_ct(&s1, gx, gy)), (GX_BE, GY_BE));

        let mut s2 = [0u8; 32];
        s2[31] = 2;
        let p2_ct = to_affine(scalar_mul_ct(&s2, gx, gy));
        let p2_dbl = to_affine(JacobianPoint { x: gx, y: gy, z: Fe::ONE }.double());
        assert_eq!(p2_ct, p2_dbl);

        let mut s3 = [0u8; 32];
        s3[31] = 3;
        let p3_ct = to_affine(scalar_mul_ct(&s3, gx, gy));
        let p2_jac = JacobianPoint { x: gx, y: gy, z: Fe::ONE }.double();
        let p3_add = to_affine(p2_jac.add_affine(gx, gy));
        assert_eq!(p3_ct, p3_add);

        let mut n_minus_1 = N_BE;
        n_minus_1[31] -= 1;
        let (rx, ry) = to_affine(scalar_mul_ct(&n_minus_1, gx, gy));
        assert_eq!(rx, GX_BE);
        assert_eq!(ry, Fe::ZERO.sub(gy).to_be_bytes());
    }

    #[test]
    fn wycheproof_p256_ecdh_and_ecdsa_der_rejections() {
        fn encode_der_int(val: &[u8]) -> Vec<u8> {
            let mut s = val;
            while s.len() > 1 && s[0] == 0 {
                s = &s[1..];
            }
            let mut out = vec![0x02];
            if (s[0] & 0x80) != 0 {
                out.push((s.len() + 1) as u8);
                out.push(0x00);
            } else {
                out.push(s.len() as u8);
            }
            out.extend_from_slice(s);
            out
        }
        fn wrap_seq(body: &[u8]) -> Vec<u8> {
            let mut out = vec![0x30, body.len() as u8];
            out.extend_from_slice(body);
            out
        }

        let d_a: [u8; 32] = hex_to_bytes("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433")
            .try_into()
            .unwrap();
        let pub_a = p256_public_key(&d_a).unwrap();

        // Invalid scalars: 0, n, n + 1, 0xff..ff.
        let mut n_plus_1 = N_BE;
        n_plus_1[31] += 1;
        for bad_s in [[0u8; 32], N_BE, n_plus_1, [0xffu8; 32]] {
            assert!(p256_public_key(&bad_s).is_none());
            assert!(p256_ecdh(&bad_s, &pub_a).is_none());
        }

        // ECDH point rejections: twist/off-curve (0,0), x==p, y==p, compressed 0x02/0x03, hybrid 0x06, bad lengths.
        let mut zero_xy = vec![0x04];
        zero_xy.resize(65, 0);
        assert!(p256_ecdh(&d_a, &zero_xy).is_none());

        let p_be = hex_to_bytes("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
        let mut x_is_p = pub_a;
        x_is_p[1..33].copy_from_slice(&p_be);
        assert!(p256_ecdh(&d_a, &x_is_p).is_none());

        let mut y_is_p = pub_a;
        y_is_p[33..65].copy_from_slice(&p_be);
        assert!(p256_ecdh(&d_a, &y_is_p).is_none());

        for &prefix in &[0x02u8, 0x03, 0x06] {
            let mut bad = pub_a;
            bad[0] = prefix;
            assert!(p256_ecdh(&d_a, &bad).is_none());
        }
        assert!(p256_ecdh(&d_a, &pub_a[..64]).is_none());
        assert!(p256_ecdh(&d_a, &pub_a[..33]).is_none());
        let mut too_long = pub_a.to_vec();
        too_long.push(0);
        assert!(p256_ecdh(&d_a, &too_long).is_none());

        // Wycheproof ECDSA DER malleability and encoding rejections.
        let qx = hex_to_bytes("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6");
        let qy = hex_to_bytes("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
        let mut pubkey = vec![0x04];
        pubkey.extend_from_slice(&qx);
        pubkey.extend_from_slice(&qy);
        let digest = sha256_bytes(b"sample");
        let r = hex_to_bytes("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
        let s = hex_to_bytes("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");

        let mut body = encode_der_int(&r);
        body.extend_from_slice(&encode_der_int(&s));
        let der = wrap_seq(&body);
        assert!(ecdsa_p256_verify_der(&pubkey, &digest, &der));

        // Low-s / malleable (r, n - s) is valid mathematically.
        let n_minus_s = BigUint::from_be_bytes(&N_BE)
            .sub_checked(&BigUint::from_be_bytes(&s))
            .unwrap()
            .to_be_bytes_padded(32);
        let mut mal_body = encode_der_int(&r);
        mal_body.extend_from_slice(&encode_der_int(&n_minus_s));
        assert!(ecdsa_p256_verify_der(&pubkey, &digest, &wrap_seq(&mal_body)));

        // Non-minimal SEQUENCE length 0x30 0x81 <len < 128>.
        let mut nonmin_seq = vec![0x30, 0x81, body.len() as u8];
        nonmin_seq.extend_from_slice(&body);
        assert!(!ecdsa_p256_verify_der(&pubkey, &digest, &nonmin_seq));

        // Indefinite SEQUENCE length 0x30 0x80.
        let mut indef = vec![0x30, 0x80];
        indef.extend_from_slice(&body);
        indef.extend_from_slice(&[0x00, 0x00]);
        assert!(!ecdsa_p256_verify_der(&pubkey, &digest, &indef));

        // Long-form INTEGER length 0x02 0x81 0x20 ...
        let mut lf_body = vec![0x02, 0x81, 0x21, 0x00];
        lf_body.extend_from_slice(&r);
        lf_body.extend_from_slice(&encode_der_int(&s));
        assert!(!ecdsa_p256_verify_der(&pubkey, &digest, &wrap_seq(&lf_body)));

        // Non-minimal leading 0x00 on positive integer (0x00 followed by MSB=0).
        let mut pad_r_body = vec![0x02, 0x02, 0x00, 0x7f];
        pad_r_body.extend_from_slice(&encode_der_int(&s));
        assert!(!ecdsa_p256_verify_der(&pubkey, &digest, &wrap_seq(&pad_r_body)));

        // Negative integer (r has MSB=1 without leading 0x00 sign pad).
        let mut neg_r_body = vec![0x02, r.len() as u8];
        neg_r_body.extend_from_slice(&r);
        neg_r_body.extend_from_slice(&encode_der_int(&s));
        assert!(!ecdsa_p256_verify_der(&pubkey, &digest, &wrap_seq(&neg_r_body)));

        // Trailing garbage byte inside or outside SEQUENCE, wrong tags, and truncations.
        let mut extra_in = body.clone();
        extra_in.push(0x00);
        assert!(!ecdsa_p256_verify_der(&pubkey, &digest, &wrap_seq(&extra_in)));

        let mut extra_out = der.clone();
        extra_out.push(0x00);
        assert!(!ecdsa_p256_verify_der(&pubkey, &digest, &extra_out));

        let mut bad_seq_tag = der.clone();
        bad_seq_tag[0] = 0x31;
        assert!(!ecdsa_p256_verify_der(&pubkey, &digest, &bad_seq_tag));

        let mut bad_int_tag = der.clone();
        bad_int_tag[2] = 0x04;
        assert!(!ecdsa_p256_verify_der(&pubkey, &digest, &bad_int_tag));

        for len in 0..der.len() {
            assert!(!ecdsa_p256_verify_der(&pubkey, &digest, &der[..len]));
        }
    }
}
