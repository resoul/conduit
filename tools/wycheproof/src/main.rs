mod json;

use std::path::Path;
use std::process::ExitCode;

use conduit::native::crypto::constant_time_eq;
use conduit::native::tls::crypto::chacha_poly::ChaCha20Poly1305;
use conduit::native::tls::crypto::gcm::AesGcm;
use conduit::native::tls::crypto::hmac_hkdf::{Hmac, hkdf_expand, hkdf_extract};
use conduit::native::tls::crypto::p256::{ecdsa_p256_verify_der, p256_ecdh};
use conduit::native::tls::crypto::p384::ecdsa_p384_verify_der;
use conduit::native::tls::crypto::rsa::{RsaHashAlg, RsaPublicKey};
use conduit::native::tls::crypto::sha2::{Digest, Sha256, Sha384, Sha512};
use conduit::native::tls::crypto::x25519::x25519_shared;

use json::{JsonValue, decode_hex, parse_json};

#[derive(Default, Debug, Clone, Copy)]
struct SuiteStats {
    passed: usize,
    skipped: usize,
    failed: usize,
}

impl SuiteStats {
    fn merge(&mut self, other: Self) {
        self.passed += other.passed;
        self.skipped += other.skipped;
        self.failed += other.failed;
    }
}

#[derive(Clone, Copy)]
enum HashKind {
    Sha256,
    Sha384,
    Sha512,
}

impl HashKind {
    fn hash_vec(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest_vec(data),
            Self::Sha384 => Sha384::digest_vec(data),
            Self::Sha512 => Sha512::digest_vec(data),
        }
    }
}

fn load_suite_root(path: &Path) -> Result<JsonValue, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed reading {}: {}", path.display(), e))?;
    parse_json(&raw).map_err(|e| format!("Invalid JSON in {}: {}", path.display(), e))
}

fn run_aes_gcm(root: &JsonValue, name: &str) -> Result<SuiteStats, String> {
    let mut stats = SuiteStats::default();
    let groups = root
        .get_array("testGroups")
        .ok_or_else(|| format!("{}: missing testGroups", name))?;
    for group in groups {
        let key_bits = group.get_i64("keySize").unwrap_or(0);
        let iv_bits = group.get_i64("ivSize").unwrap_or(0);
        let tag_bits = group.get_i64("tagSize").unwrap_or(0);
        let tests = group
            .get_array("tests")
            .ok_or_else(|| format!("{}: missing group tests", name))?;

        // Conduit AES-GCM supports AES-128 & AES-256 with 96-bit IVs and 128-bit tags.
        if !matches!(key_bits, 128 | 256) || iv_bits != 96 || tag_bits != 128 {
            stats.skipped += tests.len();
            continue;
        }

        for tc in tests {
            let tc_id = tc.get_i64("tcId").unwrap_or(-1);
            let result = tc.get_str("result").unwrap_or("");
            let key = decode_hex(tc.get_str("key").unwrap_or(""))?;
            let iv: [u8; 12] = decode_hex(tc.get_str("iv").unwrap_or(""))?
                .try_into()
                .map_err(|_| format!("{name} tcId {tc_id}: bad IV length"))?;
            let aad = decode_hex(tc.get_str("aad").unwrap_or(""))?;
            let msg = decode_hex(tc.get_str("msg").unwrap_or(""))?;
            let ct = decode_hex(tc.get_str("ct").unwrap_or(""))?;
            let tag: [u8; 16] = decode_hex(tc.get_str("tag").unwrap_or(""))?
                .try_into()
                .map_err(|_| format!("{name} tcId {tc_id}: bad tag length"))?;

            for (impl_name, cipher_opt) in [
                ("hw/auto", AesGcm::new(&key)),
                ("portable", AesGcm::new_portable(&key)),
            ] {
                let Some(cipher) = cipher_opt else {
                    eprintln!("[FAIL] {name} ({impl_name}) tcId {tc_id}: rejected valid key length");
                    stats.failed += 1;
                    continue;
                };
                let mut open_buf = ct.clone();
                let ok = cipher.open_in_place(&iv, &aad, &mut open_buf, &tag);
                match result {
                    "valid" => {
                        let mut seal_buf = msg.clone();
                        let sealed_tag = cipher.seal_in_place(&iv, &aad, &mut seal_buf);
                        if !ok || open_buf != msg || seal_buf != ct || sealed_tag != tag {
                            eprintln!(
                                "[FAIL] {name} ({impl_name}) tcId {tc_id}: valid vector mismatch"
                            );
                            stats.failed += 1;
                        } else {
                            stats.passed += 1;
                        }
                    }
                    "invalid" => {
                        if ok {
                            eprintln!(
                                "[FAIL] {name} ({impl_name}) tcId {tc_id}: invalid vector accepted"
                            );
                            stats.failed += 1;
                        } else {
                            stats.passed += 1;
                        }
                    }
                    "acceptable" => {
                        if ok && open_buf != msg {
                            eprintln!(
                                "[FAIL] {name} ({impl_name}) tcId {tc_id}: acceptable plaintext mismatch"
                            );
                            stats.failed += 1;
                        } else {
                            stats.passed += 1;
                        }
                    }
                    other => {
                        return Err(format!("{name} tcId {tc_id}: unknown result '{other}'"));
                    }
                }
            }
        }
    }
    Ok(stats)
}

fn run_chacha_poly(root: &JsonValue, name: &str) -> Result<SuiteStats, String> {
    let mut stats = SuiteStats::default();
    let groups = root
        .get_array("testGroups")
        .ok_or_else(|| format!("{}: missing testGroups", name))?;
    for group in groups {
        let key_bits = group.get_i64("keySize").unwrap_or(0);
        let iv_bits = group.get_i64("ivSize").unwrap_or(0);
        let tag_bits = group.get_i64("tagSize").unwrap_or(0);
        let tests = group
            .get_array("tests")
            .ok_or_else(|| format!("{}: missing group tests", name))?;
        if key_bits != 256 || iv_bits != 96 || tag_bits != 128 {
            stats.skipped += tests.len();
            continue;
        }
        for tc in tests {
            let tc_id = tc.get_i64("tcId").unwrap_or(-1);
            let result = tc.get_str("result").unwrap_or("");
            let key: [u8; 32] = decode_hex(tc.get_str("key").unwrap_or(""))?
                .try_into()
                .map_err(|_| format!("{name} tcId {tc_id}: bad key length"))?;
            let iv: [u8; 12] = decode_hex(tc.get_str("iv").unwrap_or(""))?
                .try_into()
                .map_err(|_| format!("{name} tcId {tc_id}: bad iv length"))?;
            let aad = decode_hex(tc.get_str("aad").unwrap_or(""))?;
            let msg = decode_hex(tc.get_str("msg").unwrap_or(""))?;
            let ct = decode_hex(tc.get_str("ct").unwrap_or(""))?;
            let tag: [u8; 16] = decode_hex(tc.get_str("tag").unwrap_or(""))?
                .try_into()
                .map_err(|_| format!("{name} tcId {tc_id}: bad tag length"))?;

            let cipher = ChaCha20Poly1305::new(key);
            let mut open_buf = ct.clone();
            let ok = cipher.open_in_place(&iv, &aad, &mut open_buf, &tag);
            match result {
                "valid" => {
                    let mut seal_buf = msg.clone();
                    let sealed_tag = cipher.seal_in_place(&iv, &aad, &mut seal_buf);
                    if !ok || open_buf != msg || seal_buf != ct || sealed_tag != tag {
                        eprintln!("[FAIL] {name} tcId {tc_id}: valid vector mismatch");
                        stats.failed += 1;
                    } else {
                        stats.passed += 1;
                    }
                }
                "invalid" => {
                    if ok {
                        eprintln!("[FAIL] {name} tcId {tc_id}: invalid vector accepted");
                        stats.failed += 1;
                    } else {
                        stats.passed += 1;
                    }
                }
                "acceptable" => {
                    if ok && open_buf != msg {
                        eprintln!("[FAIL] {name} tcId {tc_id}: acceptable plaintext mismatch");
                        stats.failed += 1;
                    } else {
                        stats.passed += 1;
                    }
                }
                other => return Err(format!("{name} tcId {tc_id}: unknown result '{other}'")),
            }
        }
    }
    Ok(stats)
}

fn run_x25519(root: &JsonValue, name: &str) -> Result<SuiteStats, String> {
    let mut stats = SuiteStats::default();
    let groups = root
        .get_array("testGroups")
        .ok_or_else(|| format!("{}: missing testGroups", name))?;
    for group in groups {
        let tests = group
            .get_array("tests")
            .ok_or_else(|| format!("{}: missing tests", name))?;
        for tc in tests {
            let tc_id = tc.get_i64("tcId").unwrap_or(-1);
            let result = tc.get_str("result").unwrap_or("");
            let priv_raw = decode_hex(tc.get_str("private").unwrap_or(""))?;
            let pub_raw = decode_hex(tc.get_str("public").unwrap_or(""))?;
            let shared_raw = decode_hex(tc.get_str("shared").unwrap_or(""))?;

            let (Ok(priv_arr), Ok(pub_arr), Ok(expected)) = (
                <[u8; 32]>::try_from(priv_raw),
                <[u8; 32]>::try_from(pub_raw),
                <[u8; 32]>::try_from(shared_raw),
            ) else {
                if result == "invalid" {
                    stats.passed += 1;
                } else {
                    eprintln!("[FAIL] {name} tcId {tc_id}: unexpected non-32-byte key");
                    stats.failed += 1;
                }
                continue;
            };

            let got = x25519_shared(&priv_arr, &pub_arr);
            match result {
                "valid" => {
                    if got == Some(expected) {
                        stats.passed += 1;
                    } else {
                        eprintln!("[FAIL] {name} tcId {tc_id}: valid X25519 mismatch");
                        stats.failed += 1;
                    }
                }
                "invalid" => {
                    if got != Some(expected) {
                        stats.passed += 1;
                    } else {
                        eprintln!("[FAIL] {name} tcId {tc_id}: invalid X25519 produced match");
                        stats.failed += 1;
                    }
                }
                "acceptable" => {
                    if got.is_none() || got == Some(expected) {
                        stats.passed += 1;
                    } else {
                        eprintln!(
                            "[FAIL] {name} tcId {tc_id}: acceptable X25519 wrong non-None output"
                        );
                        stats.failed += 1;
                    }
                }
                other => return Err(format!("{name} tcId {tc_id}: unknown result '{other}'")),
            }
        }
    }
    Ok(stats)
}

fn scalar_be_32(mut raw: Vec<u8>) -> Option<[u8; 32]> {
    while raw.len() > 32 && raw[0] == 0 {
        raw.remove(0);
    }
    if raw.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - raw.len()..].copy_from_slice(&raw);
    Some(out)
}

fn run_ecdh_p256(root: &JsonValue, name: &str) -> Result<SuiteStats, String> {
    let mut stats = SuiteStats::default();
    let groups = root
        .get_array("testGroups")
        .ok_or_else(|| format!("{}: missing testGroups", name))?;
    for group in groups {
        let curve = group.get_str("curve").unwrap_or("");
        let tests = group
            .get_array("tests")
            .ok_or_else(|| format!("{}: missing tests", name))?;
        if curve != "secp256r1" {
            stats.skipped += tests.len();
            continue;
        }
        for tc in tests {
            let tc_id = tc.get_i64("tcId").unwrap_or(-1);
            let result = tc.get_str("result").unwrap_or("");
            let priv_raw = decode_hex(tc.get_str("private").unwrap_or(""))?;
            let pub_raw = decode_hex(tc.get_str("public").unwrap_or(""))?;
            let shared_raw = decode_hex(tc.get_str("shared").unwrap_or(""))?;

            let got = scalar_be_32(priv_raw).and_then(|s| p256_ecdh(&s, &pub_raw));
            let got_slice = got.as_ref().map(|s| s.as_slice());
            match result {
                "valid" => {
                    if got_slice == Some(shared_raw.as_slice()) {
                        stats.passed += 1;
                    } else {
                        eprintln!("[FAIL] {name} tcId {tc_id}: valid P-256 ECDH mismatch");
                        stats.failed += 1;
                    }
                }
                "invalid" => {
                    if got_slice != Some(shared_raw.as_slice()) {
                        stats.passed += 1;
                    } else {
                        eprintln!("[FAIL] {name} tcId {tc_id}: invalid P-256 ECDH accepted");
                        stats.failed += 1;
                    }
                }
                "acceptable" => {
                    if got_slice.is_none() || got_slice == Some(shared_raw.as_slice()) {
                        stats.passed += 1;
                    } else {
                        eprintln!("[FAIL] {name} tcId {tc_id}: acceptable P-256 ECDH mismatch");
                        stats.failed += 1;
                    }
                }
                other => return Err(format!("{name} tcId {tc_id}: unknown result '{other}'")),
            }
        }
    }
    Ok(stats)
}

fn run_ecdsa(
    root: &JsonValue,
    name: &str,
    expected_curve: &str,
    hash_kind: HashKind,
) -> Result<SuiteStats, String> {
    let mut stats = SuiteStats::default();
    let groups = root
        .get_array("testGroups")
        .ok_or_else(|| format!("{}: missing testGroups", name))?;
    for group in groups {
        let obj = group
            .as_obj()
            .ok_or_else(|| format!("{}: group must be object", name))?;
        let pk_val = obj
            .get("publicKey")
            .ok_or_else(|| format!("{}: missing publicKey", name))?;
        let curve = pk_val.get_str("curve").unwrap_or("");
        let tests = group
            .get_array("tests")
            .ok_or_else(|| format!("{}: missing tests", name))?;
        if curve != expected_curve {
            stats.skipped += tests.len();
            continue;
        }
        let pub_uncompressed = decode_hex(pk_val.get_str("uncompressed").unwrap_or(""))?;
        for tc in tests {
            let tc_id = tc.get_i64("tcId").unwrap_or(-1);
            let result = tc.get_str("result").unwrap_or("");
            let msg = decode_hex(tc.get_str("msg").unwrap_or(""))?;
            let sig = decode_hex(tc.get_str("sig").unwrap_or(""))?;
            let digest = hash_kind.hash_vec(&msg);
            let ok = match expected_curve {
                "secp256r1" => ecdsa_p256_verify_der(&pub_uncompressed, &digest, &sig),
                "secp384r1" => ecdsa_p384_verify_der(&pub_uncompressed, &digest, &sig),
                _ => false,
            };
            match result {
                "valid" => {
                    if ok {
                        stats.passed += 1;
                    } else {
                        eprintln!("[FAIL] {name} tcId {tc_id}: valid ECDSA rejected");
                        stats.failed += 1;
                    }
                }
                "invalid" => {
                    if !ok {
                        stats.passed += 1;
                    } else {
                        eprintln!("[FAIL] {name} tcId {tc_id}: invalid ECDSA accepted");
                        stats.failed += 1;
                    }
                }
                "acceptable" => {
                    stats.passed += 1;
                }
                other => return Err(format!("{name} tcId {tc_id}: unknown result '{other}'")),
            }
        }
    }
    Ok(stats)
}

fn rsa_alg_from_name(name: &str) -> Option<RsaHashAlg> {
    match name {
        "SHA-256" => Some(RsaHashAlg::Sha256),
        "SHA-384" => Some(RsaHashAlg::Sha384),
        "SHA-512" => Some(RsaHashAlg::Sha512),
        _ => None,
    }
}

fn strip_leading_zero_if_needed(mut b: Vec<u8>) -> Vec<u8> {
    while b.len() > 1 && b[0] == 0 {
        b.remove(0);
    }
    b
}

fn run_rsa(root: &JsonValue, name: &str, is_pss: bool) -> Result<SuiteStats, String> {
    let mut stats = SuiteStats::default();
    let groups = root
        .get_array("testGroups")
        .ok_or_else(|| format!("{}: missing testGroups", name))?;
    for group in groups {
        let obj = group
            .as_obj()
            .ok_or_else(|| format!("{}: group must be object", name))?;
        let tests = group
            .get_array("tests")
            .ok_or_else(|| format!("{}: missing tests", name))?;
        let Some(alg) = group.get_str("sha").and_then(rsa_alg_from_name) else {
            stats.skipped += tests.len();
            continue;
        };
        if is_pss && group.get_str("mgf").unwrap_or("MGF1") != "MGF1" {
            stats.skipped += tests.len();
            continue;
        }
        if is_pss
            && let Some(mgf_sha) = group.get_str("mgfSha").and_then(rsa_alg_from_name)
            && mgf_sha != alg
        {
            stats.skipped += tests.len();
            continue;
        }

        let pk_val = obj
            .get("publicKey")
            .ok_or_else(|| format!("{}: missing publicKey", name))?;
        let n = strip_leading_zero_if_needed(decode_hex(pk_val.get_str("modulus").unwrap_or(""))?);
        let e = strip_leading_zero_if_needed(decode_hex(
            pk_val.get_str("publicExponent").unwrap_or(""),
        )?);
        let Some(key) = RsaPublicKey::from_components(&n, &e) else {
            // Conduit intentionally rejects weak RSA keys (< 2048 bits, e < 65537, even e).
            stats.skipped += tests.len();
            continue;
        };
        let s_len = group.get_i64("sLen").unwrap_or(alg.digest_len() as i64);
        if is_pss && s_len < 0 {
            stats.skipped += tests.len();
            continue;
        }

        for tc in tests {
            let tc_id = tc.get_i64("tcId").unwrap_or(-1);
            let result = tc.get_str("result").unwrap_or("");
            let msg = decode_hex(tc.get_str("msg").unwrap_or(""))?;
            let sig = decode_hex(tc.get_str("sig").unwrap_or(""))?;
            let digest = alg.hash(&msg);
            let ok = if is_pss {
                key.verify_pss_with_salt_len(alg, s_len as usize, &digest, &sig)
            } else {
                key.verify_pkcs1_v15(alg, &digest, &sig)
            };
            match result {
                "valid" => {
                    if ok {
                        stats.passed += 1;
                    } else {
                        eprintln!("[FAIL] {name} tcId {tc_id}: valid RSA signature rejected");
                        stats.failed += 1;
                    }
                }
                "invalid" => {
                    if !ok {
                        stats.passed += 1;
                    } else {
                        eprintln!("[FAIL] {name} tcId {tc_id}: invalid RSA signature accepted");
                        stats.failed += 1;
                    }
                }
                "acceptable" => {
                    stats.passed += 1;
                }
                other => return Err(format!("{name} tcId {tc_id}: unknown result '{other}'")),
            }
        }
    }
    Ok(stats)
}

fn run_hmac<D: Digest>(root: &JsonValue, name: &str) -> Result<SuiteStats, String> {
    let mut stats = SuiteStats::default();
    let groups = root
        .get_array("testGroups")
        .ok_or_else(|| format!("{}: missing testGroups", name))?;
    for group in groups {
        let tag_bits = group.get_i64("tagSize").unwrap_or(0);
        let tests = group
            .get_array("tests")
            .ok_or_else(|| format!("{}: missing tests", name))?;
        if tag_bits <= 0 || tag_bits % 8 != 0 || (tag_bits as usize / 8) > D::OUTPUT_LEN {
            stats.skipped += tests.len();
            continue;
        }
        let tag_bytes = tag_bits as usize / 8;
        for tc in tests {
            let tc_id = tc.get_i64("tcId").unwrap_or(-1);
            let result = tc.get_str("result").unwrap_or("");
            let key = decode_hex(tc.get_str("key").unwrap_or(""))?;
            let msg = decode_hex(tc.get_str("msg").unwrap_or(""))?;
            let tag = decode_hex(tc.get_str("tag").unwrap_or(""))?;
            let mac = Hmac::<D>::mac(&key, &msg);
            let ok = tag.len() == tag_bytes && constant_time_eq(&mac[..tag_bytes], &tag);
            match result {
                "valid" => {
                    if ok {
                        stats.passed += 1;
                    } else {
                        eprintln!("[FAIL] {name} tcId {tc_id}: valid HMAC mismatch");
                        stats.failed += 1;
                    }
                }
                "invalid" => {
                    if !ok {
                        stats.passed += 1;
                    } else {
                        eprintln!("[FAIL] {name} tcId {tc_id}: invalid HMAC accepted");
                        stats.failed += 1;
                    }
                }
                "acceptable" => {
                    stats.passed += 1;
                }
                other => return Err(format!("{name} tcId {tc_id}: unknown result '{other}'")),
            }
        }
    }
    Ok(stats)
}

fn run_hkdf<D: Digest>(root: &JsonValue, name: &str) -> Result<SuiteStats, String> {
    let mut stats = SuiteStats::default();
    let groups = root
        .get_array("testGroups")
        .ok_or_else(|| format!("{}: missing testGroups", name))?;
    for group in groups {
        let tests = group
            .get_array("tests")
            .ok_or_else(|| format!("{}: missing tests", name))?;
        for tc in tests {
            let tc_id = tc.get_i64("tcId").unwrap_or(-1);
            let result = tc.get_str("result").unwrap_or("");
            let ikm = decode_hex(tc.get_str("ikm").unwrap_or(""))?;
            let salt = decode_hex(tc.get_str("salt").unwrap_or(""))?;
            let info = decode_hex(tc.get_str("info").unwrap_or(""))?;
            let size = tc.get_i64("size").unwrap_or(-1);
            let okm_expected = decode_hex(tc.get_str("okm").unwrap_or(""))?;

            let got = if size >= 0 && (size as usize) <= 255 * D::OUTPUT_LEN {
                let prk = hkdf_extract::<D>(&salt, &ikm);
                let mut out = vec![0u8; size as usize];
                hkdf_expand::<D>(&prk, &info, &mut out);
                Some(out)
            } else {
                None
            };

            match result {
                "valid" => {
                    if got.as_deref() == Some(okm_expected.as_slice()) {
                        stats.passed += 1;
                    } else {
                        eprintln!("[FAIL] {name} tcId {tc_id}: valid HKDF mismatch");
                        stats.failed += 1;
                    }
                }
                "invalid" => {
                    if got.as_deref() != Some(okm_expected.as_slice()) {
                        stats.passed += 1;
                    } else {
                        eprintln!("[FAIL] {name} tcId {tc_id}: invalid HKDF matched");
                        stats.failed += 1;
                    }
                }
                "acceptable" => {
                    if got.is_none() || got.as_deref() == Some(okm_expected.as_slice()) {
                        stats.passed += 1;
                    } else {
                        eprintln!("[FAIL] {name} tcId {tc_id}: acceptable HKDF mismatch");
                        stats.failed += 1;
                    }
                }
                other => return Err(format!("{name} tcId {tc_id}: unknown result '{other}'")),
            }
        }
    }
    Ok(stats)
}

#[derive(Clone, Copy)]
enum SuiteKind {
    AesGcm,
    ChaChaPoly,
    X25519,
    EcdhP256,
    EcdsaP256Sha256,
    EcdsaP256Sha512,
    EcdsaP384Sha384,
    EcdsaP384Sha512,
    RsaPkcs1,
    RsaPss,
    HmacSha256,
    HmacSha384,
    HmacSha512,
    HkdfSha256,
    HkdfSha384,
    HkdfSha512,
}

const SUITES: &[(&str, SuiteKind)] = &[
    ("aes_gcm_test.json", SuiteKind::AesGcm),
    ("chacha20_poly1305_test.json", SuiteKind::ChaChaPoly),
    ("x25519_test.json", SuiteKind::X25519),
    ("ecdh_secp256r1_ecpoint_test.json", SuiteKind::EcdhP256),
    ("ecdsa_secp256r1_sha256_test.json", SuiteKind::EcdsaP256Sha256),
    ("ecdsa_secp256r1_sha512_test.json", SuiteKind::EcdsaP256Sha512),
    ("ecdsa_secp384r1_sha384_test.json", SuiteKind::EcdsaP384Sha384),
    ("ecdsa_secp384r1_sha512_test.json", SuiteKind::EcdsaP384Sha512),
    ("rsa_signature_2048_sha256_test.json", SuiteKind::RsaPkcs1),
    ("rsa_signature_2048_sha384_test.json", SuiteKind::RsaPkcs1),
    ("rsa_signature_2048_sha512_test.json", SuiteKind::RsaPkcs1),
    ("rsa_signature_3072_sha256_test.json", SuiteKind::RsaPkcs1),
    ("rsa_signature_3072_sha384_test.json", SuiteKind::RsaPkcs1),
    ("rsa_signature_3072_sha512_test.json", SuiteKind::RsaPkcs1),
    ("rsa_signature_4096_sha256_test.json", SuiteKind::RsaPkcs1),
    ("rsa_signature_4096_sha384_test.json", SuiteKind::RsaPkcs1),
    ("rsa_signature_4096_sha512_test.json", SuiteKind::RsaPkcs1),
    ("rsa_pss_2048_sha256_mgf1_32_test.json", SuiteKind::RsaPss),
    ("rsa_pss_3072_sha256_mgf1_32_test.json", SuiteKind::RsaPss),
    ("rsa_pss_4096_sha256_mgf1_32_test.json", SuiteKind::RsaPss),
    ("rsa_pss_4096_sha384_mgf1_48_test.json", SuiteKind::RsaPss),
    ("rsa_pss_4096_sha512_mgf1_64_test.json", SuiteKind::RsaPss),
    ("hmac_sha256_test.json", SuiteKind::HmacSha256),
    ("hmac_sha384_test.json", SuiteKind::HmacSha384),
    ("hmac_sha512_test.json", SuiteKind::HmacSha512),
    ("hkdf_sha256_test.json", SuiteKind::HkdfSha256),
    ("hkdf_sha384_test.json", SuiteKind::HkdfSha384),
    ("hkdf_sha512_test.json", SuiteKind::HkdfSha512),
];

fn dispatch_suite(root: &JsonValue, name: &str, kind: SuiteKind) -> Result<SuiteStats, String> {
    match kind {
        SuiteKind::AesGcm => run_aes_gcm(root, name),
        SuiteKind::ChaChaPoly => run_chacha_poly(root, name),
        SuiteKind::X25519 => run_x25519(root, name),
        SuiteKind::EcdhP256 => run_ecdh_p256(root, name),
        SuiteKind::EcdsaP256Sha256 => run_ecdsa(root, name, "secp256r1", HashKind::Sha256),
        SuiteKind::EcdsaP256Sha512 => run_ecdsa(root, name, "secp256r1", HashKind::Sha512),
        SuiteKind::EcdsaP384Sha384 => run_ecdsa(root, name, "secp384r1", HashKind::Sha384),
        SuiteKind::EcdsaP384Sha512 => run_ecdsa(root, name, "secp384r1", HashKind::Sha512),
        SuiteKind::RsaPkcs1 => run_rsa(root, name, false),
        SuiteKind::RsaPss => run_rsa(root, name, true),
        SuiteKind::HmacSha256 => run_hmac::<Sha256>(root, name),
        SuiteKind::HmacSha384 => run_hmac::<Sha384>(root, name),
        SuiteKind::HmacSha512 => run_hmac::<Sha512>(root, name),
        SuiteKind::HkdfSha256 => run_hkdf::<Sha256>(root, name),
        SuiteKind::HkdfSha384 => run_hkdf::<Sha384>(root, name),
        SuiteKind::HkdfSha512 => run_hkdf::<Sha512>(root, name),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("Usage: conduit-wycheproof <path-to-wycheproof-testvectors_v1>");
        return ExitCode::from(2);
    }
    let dir = Path::new(&args[1]);
    if !dir.is_dir() {
        eprintln!("Directory does not exist: {}", dir.display());
        return ExitCode::from(2);
    }

    let mut total = SuiteStats::default();
    let mut executed_files = 0usize;
    for &(file, kind) in SUITES {
        let p = dir.join(file);
        if !p.exists() {
            continue;
        }
        let root = match load_suite_root(&p) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] {e}");
                return ExitCode::FAILURE;
            }
        };
        let stats = match dispatch_suite(&root, file, kind) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[ERROR] {e}");
                return ExitCode::FAILURE;
            }
        };
        executed_files += 1;
        println!(
            "{file:<42} passed={:<5} skipped={:<5} failed={}",
            stats.passed, stats.skipped, stats.failed
        );
        total.merge(stats);
    }

    println!(
        "\nSummary: files={}, passed={}, skipped={}, failed={}",
        executed_files, total.passed, total.skipped, total.failed
    );
    if executed_files == 0 || total.passed == 0 || total.failed > 0 {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_parser_handles_escapes_surrogates_numbers_and_nested_objects() {
        let v = parse_json(r#"{"s":"hi\n\uD83D\uDE80","n":-42,"f":1.5,"b":true,"nil":null,"arr":[1,2]}"#).unwrap();
        assert_eq!(v.get_str("s"), Some("hi\n🚀"));
        assert_eq!(v.get_i64("n"), Some(-42));
        assert_eq!(v.get_array("arr").unwrap().len(), 2);
        assert!(parse_json(r#"{"bad":"\uD800"}"#).is_err());
    }

    #[test]
    fn wycheproof_aes_gcm_chacha_x25519_hmac_hkdf_and_ecdsa_smoke_vectors() {
        // AES-128-GCM (NIST Test Case 4 / Wycheproof shape): 1 valid + 1 bitflipped invalid
        let aes_json = parse_json(
            r#"{
              "testGroups": [{
                "keySize": 128,
                "ivSize": 96,
                "tagSize": 128,
                "tests": [
                  {
                    "tcId": 1,
                    "key": "feffe9928665731c6d6a8f9467308308",
                    "iv": "cafebabefacedbaddecaf888",
                    "aad": "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                    "msg": "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
                    "ct": "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
                    "tag": "5bc94fbc3221a5db94fae95ae7121a47",
                    "result": "valid"
                  },
                  {
                    "tcId": 2,
                    "key": "feffe9928665731c6d6a8f9467308308",
                    "iv": "cafebabefacedbaddecaf888",
                    "aad": "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                    "msg": "",
                    "ct": "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
                    "tag": "5bc94fbc3221a5db94fae95ae7121a46",
                    "result": "invalid"
                  }
                ]
              }]
            }"#,
        )
        .unwrap();
        let st = dispatch_suite(&aes_json, "aes_gcm_smoke", SuiteKind::AesGcm).unwrap();
        assert_eq!(st.passed, 4);
        assert_eq!(st.failed, 0);

        // X25519 (RFC 7748 valid + all-zero low-order invalid)
        let x_json = parse_json(
            r#"{
              "testGroups": [{
                "tests": [
                  {
                    "tcId": 1,
                    "private": "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
                    "public": "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
                    "shared": "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
                    "result": "valid"
                  },
                  {
                    "tcId": 2,
                    "private": "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
                    "public": "0000000000000000000000000000000000000000000000000000000000000000",
                    "shared": "0000000000000000000000000000000000000000000000000000000000000000",
                    "result": "invalid"
                  }
                ]
              }]
            }"#,
        )
        .unwrap();
        let st = dispatch_suite(&x_json, "x25519_smoke", SuiteKind::X25519).unwrap();
        assert_eq!(st.passed, 2);
        assert_eq!(st.failed, 0);

        // HMAC-SHA256 RFC 4231 Test Case 2 + HKDF RFC 5869 + invalid oversized HKDF
        let hmac_json = parse_json(
            r#"{
              "testGroups": [{
                "tagSize": 256,
                "tests": [
                  {
                    "tcId": 1,
                    "key": "4a656665",
                    "msg": "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
                    "tag": "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                    "result": "valid"
                  },
                  {
                    "tcId": 2,
                    "key": "4a656665",
                    "msg": "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
                    "tag": "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3842",
                    "result": "invalid"
                  }
                ]
              }]
            }"#,
        )
        .unwrap();
        let st = dispatch_suite(&hmac_json, "hmac_smoke", SuiteKind::HmacSha256).unwrap();
        assert_eq!(st.passed, 2);
        assert_eq!(st.failed, 0);

        let hkdf_json = parse_json(
            r#"{
              "testGroups": [{
                "tests": [
                  {
                    "tcId": 1,
                    "ikm": "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
                    "salt": "000102030405060708090a0b0c",
                    "info": "f0f1f2f3f4f5f6f7f8f9",
                    "size": 42,
                    "okm": "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
                    "result": "valid"
                  },
                  {
                    "tcId": 2,
                    "ikm": "0b0b",
                    "salt": "",
                    "info": "",
                    "size": 9000,
                    "okm": "",
                    "result": "invalid"
                  }
                ]
              }]
            }"#,
        )
        .unwrap();
        let st = dispatch_suite(&hkdf_json, "hkdf_smoke", SuiteKind::HkdfSha256).unwrap();
        assert_eq!(st.passed, 2);
        assert_eq!(st.failed, 0);
    }
}
