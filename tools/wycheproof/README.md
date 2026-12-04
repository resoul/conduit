# Conduit C2SP Wycheproof Runner

Zero-dependency test-vector runner verifying Conduit's pure-Rust cryptographic primitives (`conduit::native::tls::crypto`) against official [C2SP Wycheproof](https://github.com/C2SP/wycheproof) JSON test suites (`testvectors_v1/`).

## Covered Primitives

* AES-128/256-GCM (`AesGcm::new` & `AesGcm::new_portable`)
* ChaCha20-Poly1305 (`ChaCha20Poly1305`)
* X25519 ECDH (`x25519_shared`)
* P-256 ECDH (`p256_ecdh`)
* ECDSA P-256 & P-384 (`ecdsa_p256_verify_der`, `ecdsa_p384_verify_der`)
* RSA PKCS#1 v1.5 & RSASSA-PSS (2048/3072/4096-bit, SHA-256/384/512)
* HMAC (`SHA-256`, `SHA-384`, `SHA-512`)
* HKDF (`SHA-256`, `SHA-384`, `SHA-512`)

## Usage

```bash
# Run built-in offline sanity unit tests
cargo test --manifest-path tools/wycheproof/Cargo.toml

# Run against a local checkout of C2SP/wycheproof
git clone --depth 1 https://github.com/C2SP/wycheproof.git /tmp/wycheproof
cargo run --release --manifest-path tools/wycheproof/Cargo.toml -- /tmp/wycheproof/testvectors_v1
```
