# Conduit Fuzzing Workspace (`cargo-fuzz`)

Isolated coverage-guided fuzzing workspace for Conduit's network, compression, crypto/TLS, regex, JSON, and bytecode bundle parsers. Keeping this workspace separate (`[workspace]` table in `fuzz/Cargo.toml`) preserves **zero external dependencies** in the main `Cargo.toml`.

## Targets

| Target | Exercises |
| :--- | :--- |
| `ws_frames` | `WsFrameDecoder` (masked/unmasked, fragmentation, UTF-8/close-code checks) and `validate_ws_upgrade_headers` |
| `tls_x509_handshake` | `x509::parse_x509`, `pem::decode_pem_certificates`, and TLS 1.3 handshake parsers |
| `compress_deflate` | `inflate_raw`, `gunzip`, `inflate_deflate_http`, and `gzip_compress` roundtrip |
| `http_forms` | `parse_urlencoded_form{,_all}`, `parse_multipart_form`, `parse_request_cookies_map`, `sanitize_upload_filename` |
| `regex_compile_match` | Thompson NFA `compile_regex` + `.is_match`/`.find`/`.find_all`/`.captures`/`.split` |
| `bundle_decode` | `.cdtb` binary container decoder (`decode_bundle` + `Module::validate`) |
| `json_decode` | Strict RFC 8259 decoder (`decode_json_with_plan`) across maps, lists, and optionals |

## Running Locally

```bash
cargo install cargo-fuzz
rustup toolchain install nightly

# List targets
cargo +nightly fuzz list --fuzz-dir fuzz

# Run a target (from repo root)
cargo +nightly fuzz run --fuzz-dir fuzz ws_frames -- -max_total_time=60
```
